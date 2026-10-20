#!/usr/bin/env bash
# RemoteFX tile decode timing across release profile variants (31-15).
#
# Builds crates/transitus-rdp/tests/rfx_decode_timing.rs once per variant (a build time is printed
# for each), then runs the ignored timing test of every variant in turn, PASSES times, so a slow
# moment of the machine hits all variants alike. Run it on a quiet machine.
#
# Usage: scripts/rfx-decode-timing.sh [PASSES]   (default 3)
#
# A variant is a label and the cargo options that change the release profile; add one to VARIANTS
# to try another. Build output goes to the usual CARGO_TARGET_DIR (default: target/).
set -euo pipefail

cd "$(dirname "${BASH_SOURCE[0]}")/.."
passes="${1:-3}"

VARIANTS=(
    "baseline|"
    "cgu1|--config profile.release.codegen-units=1"
    "cgu1+thin|--config profile.release.codegen-units=1 --config profile.release.lto=\"thin\""
    "graphics-cgu1|--config profile.release.package.ironrdp-graphics.codegen-units=1"
)

labels=()
exes=()
for variant in "${VARIANTS[@]}"; do
    label="${variant%%|*}"
    options="${variant#*|}"
    started=$SECONDS
    # shellcheck disable=SC2086
    exe="$(cargo test --release --locked -p transitus-rdp --test rfx_decode_timing --no-run \
        --message-format=json $options 2>/dev/null |
        grep -o '"executable":"[^"]*rfx_decode_timing[^"]*"' | tail -n 1 |
        sed 's/^"executable":"//; s/"$//; s/\\\\/\//g')"
    [[ -n "$exe" ]] || { echo "build of ${label} failed" >&2; exit 1; }
    echo "build ${label}: $((SECONDS - started)) s"
    labels+=("$label")
    exes+=("$exe")
done

for pass in $(seq 1 "$passes"); do
    for i in "${!labels[@]}"; do
        printf '%s pass %s: ' "${labels[$i]}" "$pass"
        "${exes[$i]}" --ignored --nocapture 2>&1 | grep '^rfx decode'
    done
done
