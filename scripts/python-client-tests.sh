#!/usr/bin/env bash
# Builds the rpc_fixture example (a real local API server over a throwaway store) and runs the
# Python client tests in sdk/python/tests against it. Then installs the package from its
# repo path into a throwaway virtual environment and runs the tests against the installed copy,
# proving `pip install ./sdk/python` works. The built-in sysadmin scripts have their own lane:
# scripts/builtin-scripts-tests.sh.
#
# Usage: scripts/python-client-tests.sh            run on this host (needs Python 3.11+ with venv)
#        scripts/python-client-tests.sh --docker   run in the CI Rust image with Debian's Python,
#                                                  for hosts without Python (Windows)
#        scripts/python-client-tests.sh --typecheck   only type-check the package and the example scripts: mypy (pinned in
#                                                  scripts/python-pins.sh, in a throwaway venv) for --platform linux and --platform win32
#        scripts/python-client-tests.sh --lint        only lint sdk/python and examples/python: ruff check and ruff format --check (pinned in
#                                                  scripts/python-pins.sh, in a throwaway venv)
#                                                  --typecheck and --lint combine with each other and with --docker (--docker --lint)
#   TRANSITUS_PYTHON              interpreter to use on this host (default: python3, then python)
#   TRANSITUS_RPC_FIXTURE          prebuilt rpc_fixture binary (CI builds it in a separate job);
#                                  without it the script builds the example with cargo
#   TRANSITUS_LINUX_IMAGE          image for --docker (default RUST_IMAGE in scripts/lib/docker.sh)
#   TRANSITUS_LINUX_TARGET_VOLUME  named volume holding target/ (default transitus-linux-target-<hash>, one per checkout
#                                  path as in scripts/linux-check.sh; "<name>-cargo" caches downloaded crates, by default
#                                  the shared transitus-linux-target-cargo)
set -euo pipefail
# shellcheck source=scripts/lib/docker.sh
source "$(dirname "${BASH_SOURCE[0]}")/lib/docker.sh"
cd "$(dirname "$0")/.."
repo="$(pwd)"
# shellcheck source=scripts/python-pins.sh
source scripts/python-pins.sh
# shellcheck source=scripts/linux-volume.sh
source scripts/linux-volume.sh

if [ "${1:-}" = "--docker" ]; then
    shift
    image="${TRANSITUS_LINUX_IMAGE:-$RUST_IMAGE}"
    source_dir="$DOCKER_SOURCE_DIR"
    resolve_linux_volumes "$source_dir"
    # Git Bash rewrites container paths (/src, /target) unless told not to.
    MSYS_NO_PATHCONV=1 exec docker run --rm \
        -v "${source_dir}:/src:ro" \
        -v "${volume}:/target" \
        -v "${cargo_volume}:/usr/local/cargo/registry" \
        -e CARGO_TARGET_DIR=/target \
        -w /src \
        "$image" \
        bash -c "apt-get update -qq && apt-get install -y -qq --no-install-recommends python3 python3-venv >/dev/null && bash scripts/python-client-tests.sh \"\$@\"" _ "$@"
fi

typecheck=0
lint=0
for argument in "$@"; do
    case "$argument" in
        --typecheck) typecheck=1 ;;
        --lint) lint=1 ;;
        *)
            echo "$0: unknown argument: $argument" >&2
            exit 2
            ;;
    esac
done

python="${TRANSITUS_PYTHON:-}"
if [ -z "$python" ]; then
    for candidate in python3 python; do
        if "$candidate" -c 'import sys; sys.exit(sys.version_info < (3, 11))' 2>/dev/null; then
            python="$candidate"
            break
        fi
    done
fi
if [ -z "$python" ]; then
    echo "$0: no Python 3.11+ found; set TRANSITUS_PYTHON or use --docker" >&2
    exit 2
fi
"$python" --version

work="$(mktemp -d)"
trap 'rm -rf "$work"' EXIT

make_venv() {
    "$python" -m venv "$work/venv"
    venv_python="$work/venv/bin/python"
    if [ ! -x "$venv_python" ]; then
        venv_python="$work/venv/Scripts/python.exe"
    fi
}

if [ "$typecheck" = 1 ] || [ "$lint" = 1 ]; then
    make_venv
    if [ "$typecheck" = 1 ]; then
        "$venv_python" -m pip install --quiet "mypy==$MYPY_VERSION"
        # The package branches on sys.platform, so each platform sees different code. The examples import the package from this folder (the working directory).
        (
            cd sdk/python
            for platform in linux win32; do
                echo "--- mypy --platform $platform"
                "$venv_python" -m mypy --cache-dir "$work/mypy-cache" --platform "$platform" transitus ../../examples/python/example_*.py
            done
        )
    fi
    if [ "$lint" = 1 ]; then
        "$venv_python" -m pip install --quiet "ruff==$RUFF_VERSION"
        echo "--- ruff $RUFF_VERSION (check and format --check)"
        (
            cd sdk/python
            "$venv_python" -m ruff check --no-cache --config pyproject.toml . ../../examples/python
            "$venv_python" -m ruff format --check --no-cache --config pyproject.toml . ../../examples/python
        )
    fi
    exit 0
fi

if [ -z "${TRANSITUS_RPC_FIXTURE:-}" ]; then
    cargo build --locked -p transitus-script --example rpc_fixture
    target_dir="${CARGO_TARGET_DIR:-target}"
    fixture="$(cd "$target_dir/debug/examples" && pwd)/rpc_fixture"
    if [ -f "$fixture.exe" ]; then
        fixture="$fixture.exe"
    fi
    export TRANSITUS_RPC_FIXTURE="$fixture"
fi

echo "--- tests against the source tree"
(cd sdk/python && "$python" -m unittest discover -s tests -v)

cp -r sdk/python "$work/package"
mkdir "$work/run"

echo "--- tests against the pip-installed package"
make_venv
"$venv_python" -m pip install --quiet "$work/package"
(cd "$work/run" && "$venv_python" -m unittest discover -s "$repo/sdk/python/tests" -v)
