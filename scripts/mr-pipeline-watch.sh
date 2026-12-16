#!/usr/bin/env bash
# Waits for the merge request pipeline of a pushed commit and reports the failed jobs. Resolves
# the MR from the current branch when no iid is given, waits until GitLab has created the pipeline
# for the commit (so the pipeline of an earlier push is never mistaken for it), then polls that
# pipeline through `glab api` (glab must be logged in for the project of the current checkout),
# prints a line for every state change, and on a failed pipeline prints each failed job's name and
# web URL. Read-only.
#
# Usage: scripts/mr-pipeline-watch.sh [<mr-iid>] [--sha <sha>]
#        scripts/mr-pipeline-watch.sh --self-test    (runs against a fake glab)
#   --sha                  commit whose pipeline to watch (default: HEAD of the checkout)
#   WATCH_INTERVAL         seconds between polls (default 30)
#   WATCH_TIMEOUT          seconds to wait for the pipeline to finish (default 3600)
#   WATCH_APPEAR_TIMEOUT   seconds to wait for the pipeline to be created (default 300)
#   WATCH_API_RETRIES      attempts per glab api call before giving up (default 5); a failing call is
#                          retried unless GitLab answered 401, 403 or 404, and retries count toward
#                          WATCH_TIMEOUT / WATCH_APPEAR_TIMEOUT
#   WATCH_API_RETRY_DELAY  seconds before the first retry, doubled for each further one and capped
#                          at 60 (default 5)
# Exit status: 0 the pipeline passed, 1 it failed, was cancelled, skipped or needs a manual
# action, 2 a missing tool, an API error, an unknown pipeline state, no pipeline for the commit
# or the timeout.
set -euo pipefail

interval="${WATCH_INTERVAL:-30}"
timeout="${WATCH_TIMEOUT:-3600}"
appear_timeout="${WATCH_APPEAR_TIMEOUT:-300}"
api_retries="${WATCH_API_RETRIES:-5}"
api_retry_delay="${WATCH_API_RETRY_DELAY:-5}"

# Prints the message on stderr and exits with the given status.
fail() {
    local code="$1"
    shift
    echo "mr-pipeline-watch: $*" >&2
    exit "$code"
}

# Prints the response of `glab api <path>`. A failing call is retried with a doubling delay (capped
# at 60s) up to WATCH_API_RETRIES attempts, except when GitLab answered 401, 403 or 404, which a
# retry cannot fix. The optional second argument is a $SECONDS deadline: no retry is started that
# would sleep past it. Returns 1 once it gives up, after printing the last error on stderr.
api_get() {
    local path="$1" deadline="${2:-}" attempt=1 delay="$api_retry_delay" errfile out line
    errfile="$(mktemp)"
    while :; do
        if out="$(glab api "$path" 2> "$errfile")"; then
            rm -f "$errfile"
            printf '%s' "$out"
            return 0
        fi
        line="$(head -n 1 "$errfile")"
        [ -n "$line" ] || line="$(printf '%s' "$out" | head -n 1)"
        if grep -Eiq 'HTTP 40[134]|unauthorized|forbidden|not found' "$errfile" ||
            printf '%s' "$out" | grep -Eiq '"message":"40[134]|unauthorized|forbidden|not found'; then
            echo "mr-pipeline-watch: glab api error, not retried: ${line:-no output}" >&2
            rm -f "$errfile"
            return 1
        fi
        if [ "$attempt" -ge "$api_retries" ] || { [ -n "$deadline" ] && [ $((SECONDS + delay)) -ge "$deadline" ]; }; then
            echo "mr-pipeline-watch: glab api error after $attempt attempt(s): ${line:-no output}" >&2
            rm -f "$errfile"
            return 1
        fi
        echo "mr-pipeline-watch: glab api failed (attempt $attempt/$api_retries), retrying in ${delay}s: ${line:-no output}" >&2
        sleep "$delay"
        attempt=$((attempt + 1))
        delay=$((delay * 2))
        [ "$delay" -le 60 ] || delay=60
    done
}

# Prints the first value of a numeric JSON key in the input.
first_number() {
    grep -o "\"$1\":[0-9]*" | head -n 1 | grep -o '[0-9]*$' || true
}

# Prints the first value of a string JSON key in the input.
first_string() {
    grep -o "\"$1\":\"[^\"]*\"" | head -n 1 | sed "s/^\"$1\":\"//; s/\"\$//" || true
}

# Prints the name and web URL of every failed job of the pipeline.
report_failed_jobs() {
    local pipeline="$1" url="$2" jobs lines
    jobs="$(api_get "projects/:id/pipelines/$pipeline/jobs?scope=failed&per_page=100")" ||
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

watch() {
    local iid="" sha="" branch="" encoded response pipeline status url state last="" short appear_start remote_sha full

    while [ "$#" -gt 0 ]; do
        case "$1" in
            -h | --help)
                sed -n '/^# Usage:/,/^# Exit status/p' "$0" | sed 's/^# \{0,1\}//'
                exit 0
                ;;
            --sha)
                [ "$#" -ge 2 ] || fail 2 "--sha needs a commit"
                sha="$2"
                shift 2
                ;;
            -*) fail 2 "unknown option: $1" ;;
            *)
                [ -z "$iid" ] || fail 2 "usage: $0 [<mr-iid>] [--sha <sha>]"
                iid="${1#!}"
                shift
                ;;
        esac
    done
    case "$interval$timeout$appear_timeout$api_retry_delay" in
        *[!0-9]* | "") fail 2 "WATCH_INTERVAL, WATCH_TIMEOUT, WATCH_APPEAR_TIMEOUT and WATCH_API_RETRY_DELAY must be whole seconds" ;;
    esac
    case "$api_retries" in
        *[!0-9]* | "") fail 2 "WATCH_API_RETRIES must be a whole number" ;;
    esac
    [ "$api_retries" -ge 1 ] || api_retries=1

    command -v glab > /dev/null 2>&1 || fail 2 "glab is required (https://gitlab.com/gitlab-org/cli) and was not found on PATH"

    if [ -z "$sha" ]; then
        command -v git > /dev/null 2>&1 || fail 2 "git is required to find HEAD: pass --sha"
        sha="$(git rev-parse HEAD 2> /dev/null)" || fail 2 "not a git checkout: pass --sha"
    elif command -v git > /dev/null 2>&1; then
        # The pipelines API only matches a full sha, so expand an abbreviated one.
        full="$(git rev-parse --verify -q "${sha}^{commit}" 2> /dev/null || true)"
        [ -z "$full" ] || sha="$full"
    fi
    case "$sha" in
        *[!0-9a-fA-F]* | "") fail 2 "not a commit sha: $sha" ;;
    esac
    short="${sha:0:8}"

    if command -v git > /dev/null 2>&1; then
        branch="$(git symbolic-ref --short -q HEAD 2> /dev/null || true)"
    fi
    if [ -z "$iid" ]; then
        [ -n "$branch" ] || fail 2 "no current branch (detached HEAD or not a git checkout): pass the MR iid"
        encoded="$(printf '%s' "$branch" | sed 's/%/%25/g; s/+/%2B/g; s/&/%26/g; s/#/%23/g')"
        response="$(api_get "projects/:id/merge_requests?source_branch=$encoded&state=opened&order_by=updated_at")" ||
            fail 2 "glab api failed while looking up the MR of $branch"
        iid="$(printf '%s' "$response" | first_number iid)"
        [ -n "$iid" ] || fail 2 "no open MR found for branch $branch"
    fi
    case "$iid" in
        *[!0-9]* | "") fail 2 "not a merge request iid: $iid" ;;
    esac

    if [ -n "$branch" ]; then
        remote_sha="$(git ls-remote origin "refs/heads/$branch" 2> /dev/null | cut -f1 || true)"
        if [ -n "$remote_sha" ] && [ "$remote_sha" != "$sha" ]; then
            echo "warning: origin/$branch is at ${remote_sha:0:8}, not ${short}; has it been pushed?" >&2
        fi
    fi
    echo "watching MR !$iid commit $short (every ${interval}s, up to ${timeout}s)"

    appear_start="$SECONDS"
    while :; do
        response="$(api_get "projects/:id/pipelines?sha=$sha&source=merge_request_event&order_by=id&sort=desc" "$((appear_start + appear_timeout))")" ||
            fail 2 "glab api failed while looking for the pipeline of $short"
        pipeline="$(printf '%s' "$response" | first_number id)"
        [ -z "$pipeline" ] || break
        [ $((SECONDS - appear_start)) -lt "$appear_timeout" ] ||
            fail 2 "no pipeline for $short after ${appear_timeout}s - was it pushed?"
        sleep "$interval"
    done

    while :; do
        response="$(api_get "projects/:id/pipelines/$pipeline" "$timeout")" ||
            fail 2 "glab api failed while reading pipeline $pipeline"
        status="$(printf '%s' "$response" | first_string status)"
        url="$(printf '%s' "$response" | first_string web_url)"
        state="$pipeline:${status:-none}"
        if [ "$state" != "$last" ]; then
            echo "$(date +%H:%M:%S) pipeline $pipeline: ${status:-none} ${url}"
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
        [ "$SECONDS" -lt "$timeout" ] || fail 2 "timed out after ${timeout}s waiting for pipeline $pipeline"
        sleep "$interval"
    done
}

# Runs the script against a fake glab that serves canned JSON; never contacts GitLab.
self_test() {
    local self failures=0 out code
    self="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)/$(basename "${BASH_SOURCE[0]}")"
    # not local: the EXIT trap expands it after this function has returned
    work="$(mktemp -d)"
    trap 'rm -rf "$work"' EXIT
    mkdir "$work/bin"
    cat > "$work/bin/glab" << 'FAKE'
#!/usr/bin/env bash
# Serves canned responses; FAKE_DIR holds the state, FAKE_EMPTY_POLLS the empty list polls.
path="$2"
echo "$path" >> "$FAKE_DIR/calls.log"
# FAKE_FAIL_MSG makes the first FAKE_FAIL_TIMES calls (default: all) fail with that message.
if [ -n "${FAKE_FAIL_MSG:-}" ]; then
    f="$(cat "$FAKE_DIR/fails" 2> /dev/null || echo 0)"
    if [ "$f" -lt "${FAKE_FAIL_TIMES:-999999}" ]; then
        echo $((f + 1)) > "$FAKE_DIR/fails"
        echo "$FAKE_FAIL_MSG" >&2
        exit 1
    fi
fi
case "$path" in
    "projects/:id/pipelines?"*)
        n="$(cat "$FAKE_DIR/polls" 2> /dev/null || echo 0)"
        echo $((n + 1)) > "$FAKE_DIR/polls"
        if [ "$n" -lt "${FAKE_EMPTY_POLLS:-0}" ]; then
            echo '[]'
        else
            echo '[{"id":900,"iid":7,"sha":"abc","status":"success","web_url":"http://gl/p/900"},{"id":899,"status":"failed","web_url":"http://gl/p/899"}]'
        fi
        ;;
    "projects/:id/pipelines/900/jobs"*)
        echo '[{"id":5,"status":"failed","stage":"test","name":"unit","allow_failure":false,"web_url":"http://gl/-/jobs/5"}]'
        ;;
    "projects/:id/pipelines/900")
        echo "{\"id\":900,\"sha\":\"abc\",\"status\":\"$(cat "$FAKE_DIR/status")\",\"web_url\":\"http://gl/p/900\",\"user\":{\"web_url\":\"http://gl/u\"}}"
        ;;
    *)
        echo "unexpected glab call: $path" >&2
        exit 1
        ;;
esac
FAKE
    chmod +x "$work/bin/glab"

    # Runs the script from a non-checkout directory with the fake glab first on PATH.
    run() {
        : > "$work/calls.log"
        rm -f "$work/polls" "$work/fails"
        out="$(cd "$work" && PATH="$work/bin:$PATH" FAKE_DIR="$work" WATCH_INTERVAL=0 WATCH_API_RETRY_DELAY=0 bash "$self" "$@" 2>&1)" && code=0 || code=$?
    }
    check() {
        local label="$1" ok="$2"
        if [ "$ok" = yes ]; then
            echo "ok   $label"
        else
            echo "FAIL $label (exit $code): $out" >&2
            failures=$((failures + 1))
        fi
    }
    has() { printf '%s' "$out" | grep -q -- "$1" && echo yes || echo no; }
    called() { grep -q -- "$1" "$work/calls.log" && echo yes || echo no; }

    echo success > "$work/status"
    FAKE_EMPTY_POLLS=2 run 7 --sha abc123
    check "waits for the pipeline to appear, then watches it" "$([ "$code" = 0 ] && [ "$(cat "$work/polls")" = 3 ] && has 'pipeline 900: success')"

    FAKE_EMPTY_POLLS=99 WATCH_APPEAR_TIMEOUT=0 run 7 --sha abc123
    check "exits 2 when no pipeline appears" "$([ "$code" = 2 ] && has 'no pipeline for abc123 after 0s')"

    run 7 --sha abc123
    check "success exits 0 on the pinned pipeline" "$([ "$code" = 0 ] && called 'pipelines/900$')"

    echo failed > "$work/status"
    run 7 --sha abc123
    check "failed exits 1 and lists the failed jobs" "$([ "$code" = 1 ] && has 'failed: unit http://gl/-/jobs/5')"

    echo running > "$work/status"
    WATCH_TIMEOUT=0 run 7 --sha abc123
    check "a pipeline that never finishes exits 2" "$([ "$code" = 2 ] && has 'timed out')"

    echo success > "$work/status"
    run 7 --sha deadbeef01
    check "--sha is the sha that is looked up" "$([ "$code" = 0 ] && called 'sha=deadbeef01&')"

    run 7 --sha 'not a sha'
    check "rejects a malformed sha" "$([ "$code" = 2 ] && has 'not a commit sha')"

    tls='Get "https://gitlab/api/v4/x": net/http: TLS handshake timeout'
    FAKE_FAIL_MSG="$tls" FAKE_FAIL_TIMES=2 run 7 --sha abc123
    check "transient API errors are retried, then the watch ends 0" "$([ "$code" = 0 ] && [ "$(cat "$work/fails")" = 2 ] && has 'attempt 2/5), retrying.*TLS handshake timeout')"

    FAKE_FAIL_MSG="$tls" WATCH_API_RETRIES=3 run 7 --sha abc123
    check "exits 2 after the retry limit" "$([ "$code" = 2 ] && [ "$(cat "$work/fails")" = 3 ] && has 'after 3 attempt')"

    FAKE_FAIL_MSG='glab: 404 Not Found (HTTP 404)' run 7 --sha abc123
    check "a 404 exits 2 without retrying" "$([ "$code" = 2 ] && [ "$(cat "$work/fails")" = 1 ] && has 'not retried')"

    FAKE_FAIL_MSG='glab: 401 Unauthorized (HTTP 401)' run 7 --sha abc123
    check "a 401 exits 2 without retrying" "$([ "$code" = 2 ] && [ "$(cat "$work/fails")" = 1 ] && has 'not retried')"

    WATCH_API_RETRIES=x run 7 --sha abc123
    check "rejects a malformed WATCH_API_RETRIES" "$([ "$code" = 2 ] && has 'WATCH_API_RETRIES must')"

    if [ "$failures" -ne 0 ]; then
        echo "self-test: $failures check(s) failed" >&2
        exit 1
    fi
    echo "self-test: all checks passed"
}

if [ "${1:-}" = "--self-test" ]; then
    self_test
else
    watch "$@"
fi
