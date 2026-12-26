#!/usr/bin/env bash
# Semgrep OSS SAST scan of the workspace (Rust, Dockerfiles, Python, JavaScript, secrets) gated
# against the triaged baseline in ci/semgrep-baseline.json. `ci/semgrep.yml` runs this script;
# docs/dev/ci-security.md explains the design and how to triage a new finding.
#
# Reproducible and offline from semgrep.dev: the rules are the semgrep-rules repository at a
# pinned commit (tarball SHA-256 checked), never a floating registry ruleset, and the scan runs
# with metrics off, so no source or telemetry leaves the runner.
#
# Usage: scripts/semgrep.sh            run on this host (needs semgrep, curl, tar, python3)
#        scripts/semgrep.sh --docker   run in the pinned Semgrep image, for hosts without Semgrep
#                                      (Windows); the tree is streamed in without target/, because
#                                      scanning a bind mount that holds target/ takes tens of minutes
#   SEMGREP_RULES_COMMIT / SEMGREP_RULES_SHA256 / CI_SEMGREP_IMAGE
#                                  pins; default to the values in ci/semgrep.yml (single source)
#   SEMGREP_REPORT                 where to write the JSON report (default semgrep-report.json)
set -euo pipefail
cd "$(dirname "$0")/.."

# Value of a variable pinned in ci/semgrep.yml unless the environment overrides it.
pin() {
    local name="$1"
    if [ -n "${!name:-}" ]; then
        printf '%s' "${!name}"
        return
    fi
    sed -n "s/^  ${name}: \"\\([^\"]*\\)\".*/\\1/p" ci/semgrep.yml | head -n 1
}

image="$(pin CI_SEMGREP_IMAGE)"
rules_commit="$(pin SEMGREP_RULES_COMMIT)"
rules_sha256="$(pin SEMGREP_RULES_SHA256)"
if [ -z "$image" ] || [ -z "$rules_commit" ] || [ -z "$rules_sha256" ]; then
    echo "$0: could not read the pins from ci/semgrep.yml" >&2
    exit 2
fi

if [ "${1:-}" = "--docker" ]; then
    # --exclude patterns are anchored to the archive member names (./target, ...).
    # tar exits 1 when a file changes while it is read (harmless here), 2 or more on real errors.
    { tar -c --exclude=./target --exclude=./.git --exclude=./.claude --exclude=./temp --exclude=./node_modules . || [ "$?" -eq 1 ]; } |
        MSYS_NO_PATHCONV=1 docker run --rm -i \
            -e CI_SEMGREP_IMAGE="$image" \
            -e SEMGREP_RULES_COMMIT="$rules_commit" \
            -e SEMGREP_RULES_SHA256="$rules_sha256" \
            "$image" \
            bash -c 'mkdir /work && tar -x -C /work && cd /work && bash scripts/semgrep.sh'
    exit
fi

python3 -m unittest discover -s scripts/ci/tests -p "test_semgrep*.py"

report="${SEMGREP_REPORT:-semgrep-report.json}"
case "$report" in /*) ;; *) report="$(pwd)/$report" ;; esac
work="$(mktemp -d)"
trap 'rm -rf "$work"' EXIT

echo "--- fetching semgrep-rules $rules_commit"
curl --fail --silent --show-error --location --retry 3 \
    --output "$work/rules.tar.gz" \
    "https://github.com/semgrep/semgrep-rules/archive/${rules_commit}.tar.gz"
actual_sha256="$(sha256sum "$work/rules.tar.gz" | cut -d" " -f1)"
if [ "$actual_sha256" != "$rules_sha256" ]; then
    echo "$0: semgrep-rules tarball is $actual_sha256, pinned $rules_sha256" >&2
    exit 1
fi
tar -xzf "$work/rules.tar.gz" -C "$work"
rules="$work/semgrep-rules-${rules_commit}"

echo "--- semgrep $(semgrep --version)"
# Rule directories cover the sets of the security review (rust, dockerfile security and correctness,
# python, javascript, secrets); the dockerfile best-practice style rules are left out. Findings do
# not fail the scan here; the gate below compares them to the baseline.
# The per-rule file timeout leaves room for the largest source file on a loaded runner.
semgrep scan \
    --metrics=off \
    --disable-version-check \
    --quiet \
    --timeout 120 \
    --timeout-threshold 0 \
    --config "$rules/rust" \
    --config "$rules/dockerfile/security" \
    --config "$rules/dockerfile/correctness" \
    --config "$rules/python" \
    --config "$rules/javascript" \
    --config "$rules/generic/secrets" \
    --json --output "$report" \
    .

python3 scripts/semgrep_gate.py --report "$report" --baseline ci/semgrep-baseline.json
