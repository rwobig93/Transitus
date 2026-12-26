#!/usr/bin/env bash
# Thin wrapper that forwards arguments to `cargo run -p xtask`, so CI and
# developers on Linux/macOS invoke the exact same Rust code path. No
# build/test/lint logic is duplicated here; xtask owns it.
#
# --target-dir target/xtask keeps the running xtask binary out of the
# workspace's default target dir: xtask's `test` command shells out to
# `cargo nextest run --workspace`, which rebuilds the xtask crate (it has
# integration tests) and would otherwise try to overwrite the exe that is
# currently executing it (fails with "Access is denied" on Windows).
#
# --locked: without it this first cargo call would rewrite a stale Cargo.lock, and the --locked
# builds xtask starts would then pass with versions nobody committed.
set -euo pipefail

exec cargo run --locked -p xtask --target-dir target/xtask -- "$@"
