#!/usr/bin/env bash
# Validates the working tree's GitLab CI configuration with the project's CI lint API.
#
# `glab ci lint` sends only .gitlab-ci.yml, and GitLab resolves its `include: local:` files from
# the default branch, so it never sees unpushed changes under ci/. This script flattens the root
# file and every `local:` include of the working tree into one document first (top-level blocks
# copied as they are, `variables:` and the remaining non-local `include:` entries merged), then
# posts it:
#   - once without a dry run (syntax, keywords, `extends`, `!reference`, `needs`)
#   - once per `--ref` as a dry run, which simulates a push pipeline on that branch or tag and
#     lists the jobs it would create. Merge request pipelines cannot be simulated this way
#
# The flattener handles the conventions of this repository's CI files (two-space indentation,
# one block per top-level key, `- local:`/`- template:` include entries); a job defined in two
# files is reported as an error instead of being deep-merged as GitLab would.
#
# Usage:
#   scripts/ci-lint.sh [--ref <branch-or-tag>]... [--print]
#     --ref    add a dry run on that ref, e.g. `--ref main --ref v0.3.0`
#     --print  print the flattened configuration and exit (no API call)
#
# Needs `glab` logged in to the project's GitLab instance; no jq or python.
set -euo pipefail

repo_root="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$repo_root"

refs=()
print_only=0
while [ $# -gt 0 ]; do
    case "$1" in
        --ref) refs+=("${2:?--ref needs a value}"); shift 2 ;;
        --print) print_only=1; shift ;;
        -h|--help) sed -n '2,22p' "${BASH_SOURCE[0]}"; exit 0 ;;
        *) echo "ci-lint: unknown argument '$1'" >&2; exit 2 ;;
    esac
done

# Prints the `- local:` paths of a file's top-level `include:` block.
local_includes() {
    awk '
        /^[^ #-][^:]*:/ { in_include = ($0 ~ /^include:/); next }
        in_include && /^[ ]*- local:/ { sub(/^[ ]*- local:[ ]*/, ""); sub(/[ ]+#.*$/, ""); print }
    ' "$1"
}

# Flattens the given files (root first) into one YAML document on stdout.
flatten() {
    awk '
        function flush() {
            if (key == "") return
            if (key == "variables") { vars = vars body }
            else if (key == "include") { incs = incs body }
            else if (key in seen) {
                if (key != "stages" && key != "workflow" && key != "default") {
                    printf "ci-lint: top-level key \"%s\" is defined in %s and %s\n", key, seen[key], file > "/dev/stderr"
                    failed = 1
                }
            } else {
                seen[key] = file; order[++n] = key; blocks[key] = header "\n" body
            }
            key = ""; body = ""
        }
        FNR == 1 { flush() }
        /^#/ { next }
        /^[^ #-][^:]*:/ {
            flush()
            # Job names contain colons (`lint:linux:`): the key ends at the last `:` of a block
            # header, or at the first `: ` of an inline `key: value` line.
            key = $0; sub(/[ ]+#.*$/, "", key)
            if (key ~ /:[ ]*$/) sub(/:[ ]*$/, "", key); else sub(/: .*/, "", key)
            header = $0; body = ""; file = FILENAME
            in_local = 0
            next
        }
        key == "include" {
            # Drop `- local:` entries (and their continuation lines): their content is inlined.
            if ($0 ~ /^[ ]*- /) in_local = ($0 ~ /^[ ]*- local:/)
            if (in_local) next
        }
        key != "" { body = body $0 "\n" }
        END {
            flush()
            if (failed) exit 1
            if (vars != "") printf "variables:\n%s\n", vars
            if (incs ~ /[^ \n]/) printf "include:\n%s\n", incs
            for (i = 1; i <= n; i++) printf "%s\n", blocks[order[i]]
        }
    ' "$@"
}

files=(.gitlab-ci.yml)
while IFS= read -r path; do
    [ -f "$path" ] || { echo "ci-lint: included file '$path' not found" >&2; exit 1; }
    files+=("$path")
    while IFS= read -r nested; do files+=("$nested"); done < <(local_includes "$path")
done < <(local_includes .gitlab-ci.yml)

flat="$(mktemp "${TMPDIR:-/tmp}/ci-lint.XXXXXX.yml")"
trap 'rm -f "$flat"' EXIT
flatten "${files[@]}" > "$flat"

if [ "$print_only" -eq 1 ]; then
    cat "$flat"
    exit 0
fi

# Prints "valid" or the errors and warnings, then the job names of a lint API response.
report() {
    local response="$1"
    if printf '%s' "$response" | grep -q '"valid":true'; then
        echo "  valid"
    else
        echo "  INVALID"
    fi
    printf '%s' "$response" | grep -o '"errors":\[[^]]*\]' | sed 's/^/  /'
    printf '%s' "$response" | grep -o '"warnings":\[[^]]*\]' | grep -v '\[\]' | sed 's/^/  /' || true
    # Job objects start with `{"name":`; `needs` entries nested inside them do not.
    local jobs
    jobs="$(printf '%s' "$response" | grep -o '"jobs":\[.*' | grep -o '{"name":"[^"]*","stage"' | sed 's/{"name":"\([^"]*\)".*/\1/' | sort | tr '\n' ' ')"
    [ -n "$jobs" ] && echo "  jobs: $jobs"
    printf '%s' "$response" | grep -q '"valid":true'
}

status=0
echo "ci-lint: ${files[*]}"
echo "static lint:"
response="$(glab api --method POST "projects/:id/ci/lint" -F "content=@$flat" -F include_jobs=true)"
report "$response" || status=1
for ref in "${refs[@]}"; do
    echo "dry run on $ref:"
    response="$(glab api --method POST "projects/:id/ci/lint" -F "content=@$flat" -F dry_run=true -f "ref=$ref" -F include_jobs=true)"
    report "$response" || status=1
done
exit "$status"
