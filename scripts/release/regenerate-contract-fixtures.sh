#!/usr/bin/env bash
# Regenerates the release-manifest contract fixtures in
# crates/transitus-update/tests/fixtures/release-contract/ (see the README there).
#
# Usage: scripts/release/regenerate-contract-fixtures.sh
#
# 1. Seeds a dist directory per version (file content = file name, plus the per-kind
#    SHA256SUMS.<kind> fragments) and runs the real `xtask release-manifest` on it. The
#    NOTES_VERSION manifest also gets `--notes-file` and `--markdown-notes-file` with the
#    seeded release notes.
# 2. Signs the manifests with the real `minisign` CLI and three throwaway keys. The secret
#    keys live only in a scratch directory that is removed on exit.
#
# minisign is taken from PATH, or run in a public.ecr.aws/docker/library/debian:bookworm-slim container (minisign 0.11)
# when it is not installed. Only the committed outputs change; review them with git diff.
set -euo pipefail

RELEASE_SCRIPT="regenerate-contract-fixtures"
# shellcheck source=scripts/release/lib.sh
source "$(dirname "${BASH_SOURCE[0]}")/lib.sh"

KINDS=(msi zip deb appimage tarball flatpak)
ASSET_SUFFIXES=(windows-x86_64.msi windows-x86_64.zip linux-x86_64.deb linux-x86_64.AppImage linux-x86_64.tar.gz linux-x86_64.flatpak)
COMMIT="0123456789abcdef0123456789abcdef01234567"
VERSIONS=(1.2.3 1.2.2 1.2.4)
# The one version built with release notes; the others have none, so their bytes stay those of
# a manifest written before the field existed.
NOTES_VERSION="1.2.4"

# The seeded release notes. Byte-identical to NOTES_SEED in the `client_contract_tests` of
# xtask/src/commands/release_manifest.rs: CRLF lines, blank space around them, a non-ASCII
# character, a BEL (\a) the cleaning removes, a tab, quotes and backslashes.
write_notes_seed() {
    printf '  ## [1.2.4] - 2026-10-03\r\n\r\n### Features\r\n\r\n- Résumé downloads\a after a dropped connection\r\n- Signed notes:\t"quoted" and \\backslash\\\r\n\r\n' >"$1"
}

# The seeded Markdown notes, byte-identical to MARKDOWN_SEED in the same tests.
write_markdown_seed() {
    # shellcheck disable=SC2016 # the backticks are Markdown
    printf '## New features\r\n\r\n- **Transfers:** Résumé downloads after a `dropped` connection\r\n' >"$1"
}

# Signs every manifest in the current directory; runs on the host or inside the container.
sign_all() {
    umask 077
    scratch="$(mktemp -d)"
    trap 'rm -rf -- "$scratch"' EXIT
    local role
    for role in primary next rogue; do
        minisign -G -W -f -p "test-${role}.pub" -s "${scratch}/${role}.key" >/dev/null
    done
    local version tc
    for version in "${VERSIONS[@]}"; do
        tc="timestamp:1700000000 file:release-manifest.json tag:v${version}"
        local manifest="release-manifest-${version}.json"
        minisign -S -s "${scratch}/primary.key" -m "$manifest" -t "$tc" -x "${manifest}.primary.minisig" </dev/null >/dev/null
    done
    local manifest="release-manifest-1.2.3.json"
    tc="timestamp:1700000000 file:release-manifest.json tag:v1.2.3"
    minisign -S -s "${scratch}/next.key" -m "$manifest" -t "$tc" -x "${manifest}.next.minisig" </dev/null >/dev/null
    minisign -S -s "${scratch}/rogue.key" -m "$manifest" -t "$tc" -x "${manifest}.rogue.minisig" </dev/null >/dev/null
    minisign -S -l -s "${scratch}/primary.key" -m "$manifest" -t "$tc" -x "${manifest}.legacy.minisig" </dev/null >/dev/null
}

if [ "${1:-}" = "--sign-only" ]; then
    cd "$2"
    sign_all
    exit 0
fi

repo_root="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
fixtures="${repo_root}/crates/transitus-update/tests/fixtures/release-contract"
mkdir -p "$fixtures"
work="$(mktemp -d)"
trap 'rm -rf -- "$work"' EXIT

for version in "${VERSIONS[@]}"; do
    dist="${work}/dist-${version}"
    mkdir -p "$dist"
    for i in "${!KINDS[@]}"; do
        name="transitus-${version}-${ASSET_SUFFIXES[$i]}"
        printf '%s' "$name" >"${dist}/${name}"
        printf '%s  %s\n' "$(sha256sum "${dist}/${name}" | cut -d' ' -f1)" "$name" >"${dist}/SHA256SUMS.${KINDS[$i]}"
    done
    notes_args=()
    if [ "$version" = "$NOTES_VERSION" ]; then
        write_notes_seed "${work}/release-notes-${version}.md"
        write_markdown_seed "${work}/release-notes-${version}.app.md"
        notes_args=(--notes-file "${work}/release-notes-${version}.md"
            --markdown-notes-file "${work}/release-notes-${version}.app.md")
    fi
    release_log "building manifest ${version} with xtask release-manifest"
    (cd "$repo_root" && env -u CI_COMMIT_TAG scripts/xtask.sh release-manifest --dist "$dist" \
        --version "$version" --commit "$COMMIT" --output-dir "${work}/out-${version}" \
        "${notes_args[@]}")
    cp "${work}/out-${version}/release-manifest.json" "${fixtures}/release-manifest-${version}.json"
done

if command -v minisign >/dev/null 2>&1; then
    (cd "$fixtures" && sign_all)
else
    release_require_cmd docker
    release_log "minisign not on PATH, signing in public.ecr.aws/docker/library/debian:bookworm-slim"
    script_name="$(basename "${BASH_SOURCE[0]}")"
    MSYS_NO_PATHCONV=1 docker run --rm \
        -v "${fixtures}:/fx" -v "${repo_root}/scripts/release:/rel:ro" \
        public.ecr.aws/docker/library/debian:bookworm-slim bash -c \
        "apt-get update -qq && apt-get install -y -qq --no-install-recommends minisign >/dev/null && bash /rel/${script_name} --sign-only /fx"
fi

release_log "wrote fixtures to ${fixtures}"
