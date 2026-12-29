#!/usr/bin/env bash
# Builds the Transitus Flatpak from source into a local OSTree repository
# (packaging/flatpak/tech.wobig.Transitus.yml). The release bundle does not come from here:
# `cargo xtask package flatpak` packs it from the release build of the other Linux packages.
#
# Usage: scripts/flatpak/build.sh [--sources-only] [--bundle]
#   --sources-only   only regenerate the offline cargo sources (target/flatpak/cargo-sources.json)
#   --bundle         also export a single-file bundle (target/flatpak/transitus.flatpak)
#
# Steps:
#   1. fetch flatpak-cargo-generator.py at a pinned commit (SHA-256 checked) and its two Python
#      dependencies at pinned versions into a virtualenv under target/flatpak/
#   2. turn Cargo.lock into target/flatpak/cargo-sources.json (one archive source per crate)
#   3. copy the manifest next to it and run flatpak-builder into target/flatpak/repo
#
# Needs on the host: bash, curl, git, python3 (venv + pip), sha256sum; flatpak-builder with the
# org.freedesktop.Platform/Sdk and the rust-stable extension of the manifest's runtime branch
# (steps 1-2 alone only need the first group). Linux only.
#
# Env: TRANSITUS_RELEASE_VERSION (else CI_COMMIT_TAG without its v, else 0.0.0-dev) stamps the build;
#      TRANSITUS_RELEASE_DATE (YYYY-MM-DD, else the HEAD commit date) dates the AppStream release entry
#      that scripts/flatpak/add-release.sh adds to the installed metainfo (0.0.0-dev builds get a
#      development release);
#      FLATPAK_CARGO_GENERATOR_COMMIT / FLATPAK_CARGO_GENERATOR_SHA256 override the pins below.
# Exit: 0 on success, 1 on a failed step, 2 on a missing tool or bad argument.
set +x
set -euo pipefail
cd "$(dirname "$0")/../.."

COMMIT="${FLATPAK_CARGO_GENERATOR_COMMIT:-41c20aa10819cdb2a4f3ca171758a96d1955c018}"
SHA256="${FLATPAK_CARGO_GENERATOR_SHA256:-0a2db6be87d75910facef28ab46d4d6460802e8419ab850d0caa6a364d26b380}"
AIOHTTP_VERSION="3.14.5"
TOMLKIT_VERSION="0.15.2"
MANIFEST="tech.wobig.Transitus.yml"
APP_ID="tech.wobig.Transitus"
WORK="target/flatpak"

log() { printf 'flatpak-build: %s\n' "$*"; }
fail() { printf 'flatpak-build: %s\n' "$*" >&2; exit "${2:-1}"; }
need() { command -v "$1" >/dev/null 2>&1 || fail "missing tool: $1" 2; }

sources_only=0
bundle=0
for arg in "$@"; do
    case "$arg" in
        --sources-only) sources_only=1 ;;
        --bundle) bundle=1 ;;
        *) fail "unknown argument: $arg" 2 ;;
    esac
done

for tool in curl git python3 sha256sum; do need "$tool"; done
[ "$sources_only" -eq 1 ] || need flatpak-builder

mkdir -p "$WORK"
generator="$WORK/flatpak-cargo-generator.py"
curl -fsSL \
    "https://raw.githubusercontent.com/flatpak/flatpak-builder-tools/${COMMIT}/cargo/flatpak-cargo-generator.py" \
    -o "$generator"
actual="$(sha256sum "$generator" | cut -d' ' -f1)"
[ "$actual" = "$SHA256" ] || fail "flatpak-cargo-generator.py does not match its pinned SHA-256 (got $actual)"

if [ ! -x "$WORK/venv/bin/python" ]; then
    python3 -m venv "$WORK/venv"
fi
"$WORK/venv/bin/python" -m pip install --quiet \
    "aiohttp==${AIOHTTP_VERSION}" "tomlkit==${TOMLKIT_VERSION}"

log "generating cargo-sources.json from Cargo.lock"
"$WORK/venv/bin/python" "$generator" Cargo.lock -o "$WORK/cargo-sources.json"
[ "$sources_only" -eq 0 ] || { log "done: $WORK/cargo-sources.json"; exit 0; }

# The manifest's relative paths (../.. is the repository root, cargo-sources.json is a sibling)
# hold from target/flatpak/ as well as from packaging/flatpak/.
tag="${CI_COMMIT_TAG:-}"
version="${TRANSITUS_RELEASE_VERSION:-${tag#v}}"
version="${version:-0.0.0-dev}"
release_date="${TRANSITUS_RELEASE_DATE:-$(git log -1 --format=%cs)}"
sed -e "s/^    TRANSITUS_RELEASE_VERSION: .*/    TRANSITUS_RELEASE_VERSION: ${version}/" \
    -e "s/^    TRANSITUS_RELEASE_DATE: .*/    TRANSITUS_RELEASE_DATE: ${release_date}/" \
    "packaging/flatpak/${MANIFEST}" > "$WORK/${MANIFEST}"
log "running flatpak-builder"
flatpak-builder --force-clean --user --install-deps-from=flathub \
    --repo="$WORK/repo" "$WORK/build" "$WORK/${MANIFEST}"

if [ "$bundle" -eq 1 ]; then
    # Without a branch, build-bundle looks for `master`.
    branch="$(sed -n 's/^default-branch: *//p' "packaging/flatpak/${MANIFEST}")"
    flatpak build-bundle "$WORK/repo" "$WORK/transitus.flatpak" "$APP_ID" "$branch"
    log "bundle: $WORK/transitus.flatpak"
fi
log "repository: $WORK/repo"
