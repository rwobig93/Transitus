#!/usr/bin/env bash
# Runs clippy and the tests of the given workspace packages (or the whole workspace) on Linux,
# inside the Rust image the CI uses, with the system libraries the workspace needs installed
# (PC/SC and libudev headers, xkbcommon, SoftHSM2, Python 3.11, dbus-daemon) and
# TRANSITUS_REQUIRE_SOFTHSM=1, TRANSITUS_REQUIRE_PYTHON=1 and TRANSITUS_REQUIRE_DBUS=1 so the
# SoftHSM2-backed smart card tests, the Python runner tests (RLIMIT_CPU, process groups) and the
# private-bus logind test of transitus-app are mandatory instead of skipped. For Windows hosts,
# where neither SoftHSM2, Python 3.11 nor Linux-only code paths can be exercised natively.
#
# Usage: scripts/linux-check.sh <package> [<package>...]
#        scripts/linux-check.sh --workspace     (everything except xtask's tests)
#   TRANSITUS_LINUX_IMAGE          image (default RUST_IMAGE in scripts/lib/docker.sh, the CI toolchain)
#   TRANSITUS_LINUX_TEST_ARGS      extra arguments after `cargo test`,
#                                  e.g. "--test smartcard -- --nocapture"
#   TRANSITUS_LINUX_SKIP_CLIPPY    set to skip the clippy step
#   TRANSITUS_LINUX_NEXTEST        set to run the tests the way the CI test:linux job does
#                                  (`cargo nextest run`: one process per test, tests in
#                                  parallel) instead of `cargo test`; installs the cargo-nextest
#                                  version and checksum pinned in ci/linux/Dockerfile, and with
#                                  --workspace also runs the feature-gated test passes of
#                                  `xtask test` (FeaturePass::ALL entries with tests on)
#   TRANSITUS_LINUX_REPEAT         with TRANSITUS_LINUX_NEXTEST, run the tests this many times
#                                  (default 1) to shake out flaky tests; the build is shared
#   TRANSITUS_LINUX_TARGET_VOLUME  named volume holding target/ (default transitus-linux-target-<hash>,
#                                  one per worktree path so concurrent runs do not share a build
#                                  lock or stale artifacts); a second volume "<name>-cargo" caches
#                                  downloaded crates. Without the override that cache is the one
#                                  shared volume transitus-linux-target-cargo
#
# When a package named xtask is given, the git-cliff version and checksum pinned in
# ci/linux/Dockerfile are installed first (its release notes tests need git-cliff on PATH).
#
# The source tree is mounted read-only; build output lives in the named volume (bind-mounted
# target directories are far too slow).
set -euo pipefail
# shellcheck source=scripts/lib/docker.sh
source "$(dirname "${BASH_SOURCE[0]}")/lib/docker.sh"

if [ "$#" -eq 0 ]; then
    echo "usage: $0 <package> [<package>...] | --workspace" >&2
    exit 2
fi

image="${TRANSITUS_LINUX_IMAGE:-$RUST_IMAGE}"
test_args="${TRANSITUS_LINUX_TEST_ARGS:-}"
source_dir="$DOCKER_SOURCE_DIR"
# shellcheck source=scripts/linux-volume.sh
source "$(dirname "${BASH_SOURCE[0]}")/linux-volume.sh"
resolve_linux_volumes "$source_dir"

# apt packages: libpcsclite-dev (smart cards), softhsm2 (PKCS#11 tests), libxkbcommon-dev
# (transitus-app), libudev-dev + pkg-config (FIDO through hidapi), python3 (3.11 in bookworm,
# the Python runner tests), dbus-daemon (the private bus of the transitus-app logind test),
# libasound2-dev (RDP audio output through cpal and ALSA).
apt_packages="libpcsclite-dev softhsm2 python3 libxkbcommon-dev libudev-dev pkg-config dbus-daemon libasound2-dev"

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

# The git-cliff pin lives in the CI image recipe too (sha512; the tarball holds git-cliff-<version>/git-cliff).
cliff_install="true"
for package in "$@"; do
    if [ "$package" = "xtask" ]; then
        dockerfile="$(dirname "$0")/../ci/linux/Dockerfile"
        cliff_version="$(sed -n 's/^ARG GIT_CLIFF_VERSION=//p' "$dockerfile")"
        cliff_sha512="$(sed -n 's/^ARG GIT_CLIFF_SHA512=//p' "$dockerfile")"
        if [ -z "$cliff_version" ] || [ -z "$cliff_sha512" ]; then
            echo "$0: GIT_CLIFF_VERSION/GIT_CLIFF_SHA512 not found in $dockerfile" >&2
            exit 1
        fi
        cliff_url="https://github.com/orhun/git-cliff/releases/download/v${cliff_version}/git-cliff-${cliff_version}-x86_64-unknown-linux-musl.tar.gz"
        cliff_install="curl -fsSL -o /tmp/git-cliff.tar.gz '${cliff_url}'
        echo '${cliff_sha512}  /tmp/git-cliff.tar.gz' | sha512sum -c - >/dev/null
        tar -xzf /tmp/git-cliff.tar.gz -C /usr/local/cargo/bin --strip-components=1 git-cliff-${cliff_version}/git-cliff"
        break
    fi
done

test_step="cargo test --locked ${test_scope} ${test_args}"
if [ -n "${TRANSITUS_LINUX_NEXTEST:-}" ]; then
    repeat="${TRANSITUS_LINUX_REPEAT:-1}"
    case "$repeat" in
        '' | *[!0-9]* | 0)
            echo "$0: TRANSITUS_LINUX_REPEAT must be a positive integer" >&2
            exit 2
            ;;
    esac
    # The nextest pin lives in the CI image recipe, so a bump there is picked up here.
    dockerfile="$(dirname "$0")/../ci/linux/Dockerfile"
    nextest_version="$(sed -n 's/^ARG NEXTEST_VERSION=//p' "$dockerfile")"
    nextest_sha256="$(sed -n 's/^ARG NEXTEST_SHA256=//p' "$dockerfile")"
    if [ -z "$nextest_version" ] || [ -z "$nextest_sha256" ]; then
        echo "$0: NEXTEST_VERSION/NEXTEST_SHA256 not found in $dockerfile" >&2
        exit 1
    fi
    nextest_url="https://github.com/nextest-rs/nextest/releases/download/cargo-nextest-${nextest_version}/cargo-nextest-${nextest_version}-x86_64-unknown-linux-musl.tar.gz"
    nextest_install="curl -fsSL -o /tmp/nextest.tar.gz '${nextest_url}'
        echo '${nextest_sha256}  /tmp/nextest.tar.gz' | sha256sum -c - >/dev/null
        tar -xzf /tmp/nextest.tar.gz -C /usr/local/cargo/bin cargo-nextest"
    nextest_runs="cargo nextest run --locked ${test_scope} ${test_args}"
    if [ "$1" = "--workspace" ]; then
        # Mirrors the feature passes of `xtask test` (FeaturePass::ALL with tests on).
        nextest_runs="${nextest_runs}
            cargo nextest run --locked --no-fail-fast -p transitus-update --features e2e-test-hooks"
    fi
    test_step="${nextest_install}
        for run in \$(seq 1 ${repeat}); do
            echo \"== nextest run \$run of ${repeat}\"
            ${nextest_runs}
        done"
fi

# Git Bash rewrites container paths (/src, /target) unless told not to.
MSYS_NO_PATHCONV=1 docker run --rm \
    -v "${source_dir}:/src:ro" \
    -v "${volume}:/target" \
    -v "${cargo_volume}:/usr/local/cargo/registry" \
    -e CARGO_TARGET_DIR=/target \
    -e TRANSITUS_REQUIRE_SOFTHSM=1 \
    -e TRANSITUS_REQUIRE_PYTHON=1 \
    -e TRANSITUS_REQUIRE_DBUS=1 \
    -w /src \
    "$image" \
    bash -c "set -euo pipefail
        apt-get update -qq
        apt-get install -y -qq --no-install-recommends ${apt_packages} >/dev/null
        rustup component add clippy >/dev/null 2>&1 || true
        ${clippy_step}
        ${cliff_install}
        ${test_step}"
