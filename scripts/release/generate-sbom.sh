#!/usr/bin/env bash
# Writes the release SBOM: one CycloneDX JSON document for the shipped crates, named
# transitus-<version>.cdx.json, into the dist directory (ci/release.yml `release-sbom`).
#
# Usage: scripts/release/generate-sbom.sh [--out-dir DIR]
#   --out-dir   where the SBOM goes (default target/package/dist)
#
# The SBOM describes `transitus-app` with its full dependency graph for every target (all
# platforms the packages ship on, no build or dev dependencies). `transitus-cli` ships in the
# same packages and its dependencies are a subset of the app's, so one document covers both.
# The component version inside the document is the Cargo manifest version; the file name
# carries the release version.
#
# Environment:
#   CI_COMMIT_TAG            vMAJOR.MINOR.PATCH tag, or RELEASE_VERSION for a local run
#   RELEASE_VERSION          explicit MAJOR.MINOR.PATCH, wins over CI_COMMIT_TAG
#   CARGO_CYCLONEDX_BIN      use this cargo-cyclonedx binary instead of downloading the pin
#   CARGO_CYCLONEDX_VERSION / CARGO_CYCLONEDX_SHA256   override the pinned Linux musl release
#
# Fails when the version is not a release version, when the download does not match the
# pinned SHA-256, when cargo changes Cargo.lock (the SBOM must describe the locked tree), or
# when the output does not parse as a document that lists transitus-app. Exit 0 on success.
set +x
set -euo pipefail

RELEASE_SCRIPT="generate-sbom"
# shellcheck source=scripts/release/lib.sh
source "$(dirname "${BASH_SOURCE[0]}")/lib.sh"
cd "$(dirname "${BASH_SOURCE[0]}")/../.."

# cargo-cyclonedx 0.5.10 (2026-11-10), https://github.com/CycloneDX/cyclonedx-rust-cargo/releases;
# the SHA-256 is from the release's sha256.sum. Keep both when bumping.
CARGO_CYCLONEDX_VERSION="${CARGO_CYCLONEDX_VERSION:-0.5.10}"
CARGO_CYCLONEDX_SHA256="${CARGO_CYCLONEDX_SHA256:-528be9dd99ae522c3ee14fb881fd0cbf51767e8f12b74248f437e6a66b1a3c1b}"
SPEC_VERSION="1.5"
SBOM_CRATE="crates/transitus-app"

out_dir="target/package/dist"
while [ $# -gt 0 ]; do
    case "$1" in
    --out-dir)
        [ $# -ge 2 ] || release_fail "--out-dir needs a directory"
        out_dir="$2"
        shift 2
        ;;
    *) release_fail "unknown argument: $1" ;;
    esac
done

version="${RELEASE_VERSION:-${CI_COMMIT_TAG:-}}"
version="${version#v}"
release_is_version "$version" || release_fail "'${version}' is not a MAJOR.MINOR.PATCH release version (set CI_COMMIT_TAG or RELEASE_VERSION)"
release_require_cmd cargo sha256sum

work="$(mktemp -d)"
# cargo-cyclonedx writes one file per workspace member next to its Cargo.toml.
cleanup() {
    rm -rf "$work"
    find crates xtask -maxdepth 2 -name 'transitus-sbom.json' -delete
}
trap cleanup EXIT

tool="${CARGO_CYCLONEDX_BIN:-}"
if [ -z "$tool" ]; then
    release_require_cmd curl tar xz
    archive_name="cargo-cyclonedx-x86_64-unknown-linux-musl"
    release_log "downloading cargo-cyclonedx ${CARGO_CYCLONEDX_VERSION}"
    curl --fail --silent --show-error --location --retry 3 \
        --output "${work}/${archive_name}.tar.xz" \
        "https://github.com/CycloneDX/cyclonedx-rust-cargo/releases/download/cargo-cyclonedx-${CARGO_CYCLONEDX_VERSION}/${archive_name}.tar.xz"
    echo "${CARGO_CYCLONEDX_SHA256}  ${work}/${archive_name}.tar.xz" | sha256sum --check --strict --quiet ||
        release_fail "the downloaded cargo-cyclonedx does not match its pinned SHA-256"
    tar -xJf "${work}/${archive_name}.tar.xz" -C "$work"
    tool="${work}/${archive_name}/cargo-cyclonedx"
fi

lock_before="$(sha256sum Cargo.lock)"
release_log "generating the SBOM for ${SBOM_CRATE}"
"$tool" cyclonedx \
    --manifest-path "${SBOM_CRATE}/Cargo.toml" \
    --format json \
    --spec-version "$SPEC_VERSION" \
    --target all \
    --no-build-deps \
    --override-filename "transitus-sbom"
generated="${SBOM_CRATE}/transitus-sbom.json"
[ -s "$generated" ] || release_fail "cargo-cyclonedx wrote no ${generated}"

[ "$(sha256sum Cargo.lock)" = "$lock_before" ] || release_fail "cargo changed Cargo.lock; commit a current lock file"
grep -q '"bomFormat": "CycloneDX"' "$generated" || release_fail "${generated} is not a CycloneDX document"
grep -q '"name": "transitus-app"' "$generated" || release_fail "${generated} does not list transitus-app"

mkdir -p "$out_dir"
mv "$generated" "${out_dir}/transitus-${version}.cdx.json"
release_log "wrote ${out_dir}/transitus-${version}.cdx.json"
