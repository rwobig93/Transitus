#!/usr/bin/env bash
# Builds the rpc_fixture example (a real local API server over a throwaway store) and runs the
# Python client tests in examples/python/tests against it. Then installs the package from its
# repo path into a throwaway virtual environment and runs the tests against the installed copy,
# proving `pip install ./examples/python` works. Also runs the unit tests of the built-in scripts' sysadmin helper
# (builtin-scripts/tests/core, which imports this client from the source tree) and, with --typecheck, mypy over it.
#
# Usage: scripts/python-client-tests.sh            run on this host (needs Python 3.11+ with venv)
#        scripts/python-client-tests.sh --docker   run in the CI Rust image with Debian's Python,
#                                                  for hosts without Python (Windows)
#        scripts/python-client-tests.sh --typecheck   only type-check the package: mypy (pinned below, in a
#                                                  throwaway venv) for --platform linux and --platform win32;
#                                                  combines with --docker (--docker --typecheck)
#   TRANSITUS_PYTHON              interpreter to use on this host (default: python3, then python)
#   TRANSITUS_RPC_FIXTURE          prebuilt rpc_fixture binary (CI builds it in a separate job);
#                                  without it the script builds the example with cargo
#   TRANSITUS_LINUX_IMAGE          image for --docker (default public.ecr.aws/docker/library/rust:1.98.1-bookworm)
#   TRANSITUS_LINUX_TARGET_VOLUME  named volume holding target/ (default transitus-linux-target)
set -euo pipefail
cd "$(dirname "$0")/.."
repo="$(pwd)"
mypy_version="2.4.0"

if [ "${1:-}" = "--docker" ]; then
    shift
    image="${TRANSITUS_LINUX_IMAGE:-public.ecr.aws/docker/library/rust:1.98.1-bookworm}"
    volume="${TRANSITUS_LINUX_TARGET_VOLUME:-transitus-linux-target}"
    source_dir="$(pwd -W 2>/dev/null || pwd)"
    # Git Bash rewrites container paths (/src, /target) unless told not to.
    MSYS_NO_PATHCONV=1 exec docker run --rm \
        -v "${source_dir}:/src:ro" \
        -v "${volume}:/target" \
        -v "${volume}-cargo:/usr/local/cargo/registry" \
        -e CARGO_TARGET_DIR=/target \
        -w /src \
        "$image" \
        bash -c "apt-get update -qq && apt-get install -y -qq --no-install-recommends python3 python3-venv >/dev/null && bash scripts/python-client-tests.sh \"\$@\"" _ "$@"
fi

typecheck=0
case "${1:-}" in
    "") ;;
    --typecheck) typecheck=1 ;;
    *)
        echo "$0: unknown argument: $1" >&2
        exit 2
        ;;
esac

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

if [ "$typecheck" = 1 ]; then
    make_venv
    "$venv_python" -m pip install --quiet "mypy==$mypy_version"
    # The package branches on sys.platform, so each platform sees different code.
    (
        cd examples/python
        for platform in linux win32; do
            echo "--- mypy --platform $platform"
            "$venv_python" -m mypy --cache-dir "$work/mypy-cache" --platform "$platform" transitus
        done
    )
    # The sysadmin helper of the built-in scripts imports this package; its settings are in builtin-scripts/pyproject.toml.
    echo "--- mypy builtin-scripts (transitus_sysadmin and its tests)"
    (cd builtin-scripts && "$venv_python" -m mypy --cache-dir "$work/mypy-cache-builtin" lib/transitus_sysadmin tests)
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
(cd examples/python && "$python" -m unittest discover -s tests -v)

echo "--- sysadmin helper tests (builtin-scripts/tests/core, against the source tree client)"
"$python" -m unittest discover -s builtin-scripts/tests/core -t builtin-scripts -v

cp -r examples/python "$work/package"
mkdir "$work/run"

echo "--- tests against the pip-installed package"
make_venv
"$venv_python" -m pip install --quiet "$work/package"
(cd "$work/run" && "$venv_python" -m unittest discover -s "$repo/examples/python/tests" -v)
