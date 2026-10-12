#!/usr/bin/env bash
# Runs clippy and the tests of the given workspace packages (or the whole workspace) on Linux,
# inside the Rust image the CI uses, with the system libraries the workspace needs installed
# (PC/SC and libudev headers, xkbcommon, SoftHSM2, Python 3.11) and TRANSITUS_REQUIRE_SOFTHSM=1
# and TRANSITUS_REQUIRE_PYTHON=1 so the SoftHSM2-backed smart card tests and the Python runner
# tests (RLIMIT_CPU, process groups) are mandatory instead of skipped. For Windows hosts, where
# neither SoftHSM2, Python 3.11 nor Linux-only code paths can be exercised natively.
#
# Usage: scripts/linux-check.sh <package> [<package>...]
#        scripts/linux-check.sh --workspace     (everything except xtask's tests)
#   TRANSITUS_LINUX_IMAGE          image (default public.ecr.aws/docker/library/rust:1.98.1-bookworm, the CI toolchain)
#   TRANSITUS_LINUX_TEST_ARGS      extra arguments after `cargo test`,
#                                  e.g. "--test smartcard -- --nocapture"
#   TRANSITUS_LINUX_SKIP_CLIPPY    set to skip the clippy step
#   TRANSITUS_LINUX_TARGET_VOLUME  named volume holding target/ (default transitus-linux-target);
#                                  a second volume "<name>-cargo" caches downloaded crates
#
# The source tree is mounted read-only; build output lives in the named volume (bind-mounted
# target directories are far too slow).
set -euo pipefail

if [ "$#" -eq 0 ]; then
    echo "usage: $0 <package> [<package>...] | --workspace" >&2
    exit 2
fi

image="${TRANSITUS_LINUX_IMAGE:-public.ecr.aws/docker/library/rust:1.98.1-bookworm}"
volume="${TRANSITUS_LINUX_TARGET_VOLUME:-transitus-linux-target}"
test_args="${TRANSITUS_LINUX_TEST_ARGS:-}"
source_dir="$(pwd -W 2>/dev/null || pwd)"

# apt packages: libpcsclite-dev (smart cards), softhsm2 (PKCS#11 tests), libxkbcommon-dev
# (transitus-app), libudev-dev + pkg-config (FIDO through hidapi), python3 (3.11 in bookworm,
# the Python runner tests).
apt_packages="libpcsclite-dev softhsm2 python3 libxkbcommon-dev libudev-dev pkg-config"

if [ "$1" = "--workspace" ]; then
    if [ "$#" -ne 1 ]; then
        echo "$0: --workspace takes no packages" >&2
        exit 2
    fi
    clippy_scope="--workspace"
    # xtask's tests drive cargo/nextest and are covered by `cargo xtask ci` on the host.
    test_scope="--workspace --exclude xtask --no-fail-fast"
else
    package_args=""
    for package in "$@"; do
        package_args="$package_args -p $package"
    done
    clippy_scope="$package_args"
    test_scope="$package_args"
fi

clippy_step="cargo clippy --locked ${clippy_scope} --all-targets -- -D warnings"
if [ -n "${TRANSITUS_LINUX_SKIP_CLIPPY:-}" ]; then
    clippy_step="true"
fi

# Git Bash rewrites container paths (/src, /target) unless told not to.
MSYS_NO_PATHCONV=1 docker run --rm \
    -v "${source_dir}:/src:ro" \
    -v "${volume}:/target" \
    -v "${volume}-cargo:/usr/local/cargo/registry" \
    -e CARGO_TARGET_DIR=/target \
    -e TRANSITUS_REQUIRE_SOFTHSM=1 \
    -e TRANSITUS_REQUIRE_PYTHON=1 \
    -w /src \
    "$image" \
    bash -c "set -euo pipefail
        apt-get update -qq
        apt-get install -y -qq --no-install-recommends ${apt_packages} >/dev/null
        rustup component add clippy >/dev/null 2>&1 || true
        ${clippy_step}
        cargo test --locked ${test_scope} ${test_args}"
