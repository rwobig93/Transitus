#!/usr/bin/env bash
# Builds, tests and runs the cargo-fuzz targets of fuzz/ in the Rust container the CI jobs use
# (the targets were built and run on Linux only; this is the way to run them from a Windows
# host). Wraps the docker command documented in fuzz/README.md; the fuzzing itself stays in
# `cargo xtask fuzz`.
#
# Usage:
#   scripts/fuzz-docker.sh run [xtask fuzz args...]   e.g. run --target ssh_proxy --seconds 300
#   scripts/fuzz-docker.sh check                      cargo +nightly check of the fuzz crate (all targets)
#   scripts/fuzz-docker.sh test                       fuzz crate unit tests (corpus and regression replay)
#   scripts/fuzz-docker.sh seeds                      regenerate the protocol seed corpora
#   scripts/fuzz-docker.sh replay <target> <file...>  run one target once per file (a saved crash or timeout),
#                                                     report PASS or FAIL per file, exit non-zero if any failed
#
# Environment:
#   FUZZ_TARGET_VOLUME  named volume for CARGO_TARGET_DIR (build output and the work corpus,
#                       which must not live on a bind mount: about 10x slower), default
#                       transitus-fuzz-target-<checksum of this checkout's path> so two checkouts
#                       (or a git archive copy) never share build output
#   FUZZ_REPLAY_TIMEOUT per-file timeout in seconds for replay, default 60
#   FUZZ_TOOLCHAIN      nightly, default nightly-2026-11-05 (keep in step with ci/fuzz.yml)
#   FUZZ_IMAGE          container image, default RUST_IMAGE in scripts/lib/docker.sh
# The cargo and rustup homes live in the volumes transitus-fuzz-cargo and transitus-fuzz-rustup
# so the toolchain and cargo-fuzz (needed by run and replay, installed on first use) install once.
set -euo pipefail
# shellcheck source=scripts/lib/docker.sh
source "$(dirname "${BASH_SOURCE[0]}")/lib/docker.sh"

repo_root="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
if [[ "$(uname -s)" == MINGW* || "$(uname -s)" == MSYS* ]]; then
    export MSYS_NO_PATHCONV=1
    mount_source="$DOCKER_SOURCE_DIR"
else
    mount_source="$repo_root"
fi

command="${1:-run}"
shift || true

toolchain="${FUZZ_TOOLCHAIN:-nightly-2026-11-05}"
cargo_fuzz_version="0.13.2"
image="${FUZZ_IMAGE:-$RUST_IMAGE}"
tree_id="$(printf '%s' "$repo_root" | cksum | cut -d' ' -f1)"
target_volume="${FUZZ_TARGET_VOLUME:-transitus-fuzz-target-$tree_id}"
replay_timeout="${FUZZ_REPLAY_TIMEOUT:-60}"

case "$command" in
    run)
        inner='cargo run --locked -p xtask --target-dir /target/xtask -- fuzz --toolchain "$FUZZ_TOOLCHAIN" "$@"'
        ;;
    check)
        inner='cargo "+$FUZZ_TOOLCHAIN" check --manifest-path fuzz/Cargo.toml --bins --lib --tests'
        ;;
    test)
        inner='cargo "+$FUZZ_TOOLCHAIN" test --manifest-path fuzz/Cargo.toml --lib "$@"'
        ;;
    seeds)
        inner='cargo "+$FUZZ_TOOLCHAIN" test --manifest-path fuzz/Cargo.toml --lib -- --ignored write_protocol_seeds'
        ;;
    replay)
        # replay <target> <file...>: runs the target once per file (a saved crash or timeout) and
        # reports every file instead of stopping at the first failure
        inner='target="${1:?replay needs a target and at least one file}"; shift
[ "$#" -gt 0 ] || { echo "replay needs at least one file" >&2; exit 2; }
failed=()
for file in "$@"; do
    if cargo "+$FUZZ_TOOLCHAIN" fuzz run --fuzz-dir fuzz "$target" "$file" -- -timeout="$FUZZ_REPLAY_TIMEOUT"; then
        echo "PASS $file"
    else
        echo "FAIL $file"
        failed+=("$file")
    fi
done
if [ "${#failed[@]}" -gt 0 ]; then
    echo "${#failed[@]} of $# files failed:" >&2
    printf "  %s\n" "${failed[@]}" >&2
    exit 1
fi'
        ;;
    *)
        echo "unknown command '$command' (run, check, test, seeds, replay)" >&2
        exit 2
        ;;
esac

setup='rustup toolchain list | grep -q "^$FUZZ_TOOLCHAIN" || rustup toolchain install "$FUZZ_TOOLCHAIN" --profile minimal'
if [ "$command" = run ] || [ "$command" = replay ]; then
    setup="$setup"'; cargo fuzz --version 2>/dev/null | grep -qx "cargo-fuzz $CARGO_FUZZ_VERSION" || cargo install --locked cargo-fuzz --version "$CARGO_FUZZ_VERSION"'
fi

exec docker run --rm \
    -v "$mount_source:/src" \
    -v transitus-fuzz-cargo:/usr/local/cargo \
    -v transitus-fuzz-rustup:/usr/local/rustup \
    -v "$target_volume:/target" \
    -e CARGO_TARGET_DIR=/target \
    -e "FUZZ_TOOLCHAIN=$toolchain" \
    -e "FUZZ_REPLAY_TIMEOUT=$replay_timeout" \
    -e "CARGO_FUZZ_VERSION=$cargo_fuzz_version" \
    -w /src \
    "$image" \
    bash -c "set -euo pipefail; $setup; $inner" fuzz-docker "$@"
