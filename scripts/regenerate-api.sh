#!/usr/bin/env bash
# Regenerates the automation API schema (crates/transitus-script/schema/) and editor typings
# (crates/transitus-script/typings/) from the Rust model, via the same test that fails in CI
# when they drift. Run it after changing the model and commit the result.
set -euo pipefail
cd "$(dirname "$0")/.."
TRANSITUS_REGENERATE_API=1 cargo test -p transitus-script --test generated_files
