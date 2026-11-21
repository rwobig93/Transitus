#!/usr/bin/env bash
# Read-only check that the generic release package `transitus` cannot be replaced or deleted
# by a Developer or a merge request pipeline: a package protection rule must cover it with
# a push level of maintainer or above, and the group must refuse duplicate generic uploads.
#
# Fetches the project's package protection rules and the group's package settings with `glab`,
# then lets `xtask package-protection` evaluate them (exit 1 and the findings on stderr when
# a setting is missing or too weak).
#
# Usage:
#   scripts/ci/check-package-protection.sh [package]
#
# Needs `glab` logged in to the project's GitLab instance with a Maintainer token that has the
# `read_api` scope, and `jq`. Run from a checkout of the repository.
set -euo pipefail

repo_root="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
cd "$repo_root"

package="${1:-transitus}"

for command in glab jq; do
    command -v "$command" >/dev/null 2>&1 || {
        echo "check-package-protection: '$command' is not on PATH" >&2
        exit 2
    }
done

work="$(mktemp -d)"
trap 'rm -rf "$work"' EXIT

# Package settings belong to the top-level group, the first segment of the project path.
group="$(glab api projects/:id | jq -r '.path_with_namespace | split("/")[0]')"

glab api projects/:id/packages/protection/rules >"$work/rules.json"
glab api graphql -f query="query { group(fullPath: \"${group}\") { packageSettings { genericDuplicatesAllowed genericDuplicateExceptionRegex } } }" >"$work/settings.json"

bash scripts/xtask.sh package-protection --package "$package" --rules "$work/rules.json" --settings "$work/settings.json"
