#!/usr/bin/env bash
# Tests, type-checks and lints the built-in sysadmin scripts (builtin-scripts/) and their helper package
# (builtin-scripts/lib/transitus_sysadmin): unit tests of the helper, the test harness, the script lint test and the
# tests of every script, all without SSH, a GUI or a running Transitus.
#
# Usage: scripts/builtin-scripts-tests.sh                  run the unit tests on this host (needs Python 3.11+)
#        scripts/builtin-scripts-tests.sh --typecheck      mypy --strict (pinned in scripts/python-pins.sh) in a throwaway venv
#        scripts/builtin-scripts-tests.sh --lint           ruff check and ruff format --check (RUFF_VERSION, pinned in scripts/python-pins.sh)
#        scripts/builtin-scripts-tests.sh --docker ...     run the same inside the CI Python image (read from ci/script-examples.yml),
#                                                          for hosts without Python (Windows); combines with the other flags
# --typecheck and --lint select those lanes only; give both to run both. Without either, the unit tests run.
#   TRANSITUS_PYTHON   interpreter to use on this host (default: python3, then python)
set -euo pipefail
cd "$(dirname "$0")/.."
# shellcheck source=scripts/python-pins.sh
source scripts/python-pins.sh

typecheck=0
lint=0
docker_run=0
forward=()
for argument in "$@"; do
    case "$argument" in
        --typecheck) typecheck=1 ;;
        --lint) lint=1 ;;
        --docker) docker_run=1 ;;
        *)
            echo "$0: unknown argument: $argument" >&2
            exit 2
            ;;
    esac
    [ "$argument" = "--docker" ] || forward+=("$argument")
done

if [ "$docker_run" = 1 ]; then
    image="$(sed -n 's/^  CI_PYTHON_IMAGE: "\(.*\)"$/\1/p' ci/script-examples.yml)"
    if [ -z "$image" ]; then
        echo "$0: CI_PYTHON_IMAGE not found in ci/script-examples.yml" >&2
        exit 2
    fi
    source_dir="$(pwd -W 2>/dev/null || pwd)"
    # The repository is mounted read-only; Git Bash rewrites container paths (/src) unless told not to.
    MSYS_NO_PATHCONV=1 exec docker run --rm \
        -u 0 \
        -e PYTHONDONTWRITEBYTECODE=1 \
        -v "${source_dir}:/src:ro" \
        -w /src \
        "$image" \
        bash scripts/builtin-scripts-tests.sh ${forward[@]+"${forward[@]}"}
fi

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

# A throwaway virtual environment with one pinned tool installed; sets venv_python.
make_venv() {
    "$python" -m venv "$work/venv"
    venv_python="$work/venv/bin/python"
    if [ ! -x "$venv_python" ]; then
        venv_python="$work/venv/Scripts/python.exe"
    fi
    "$venv_python" -m pip install --quiet "$1"
}

if [ "$typecheck" = 1 ] || [ "$lint" = 1 ]; then
    if [ "$typecheck" = 1 ]; then
        make_venv "mypy==$MYPY_VERSION"
        echo "--- mypy --strict (builtin-scripts/lib, tests and the scripts)"
        # Script files have hyphenated, digit-leading names, so they are named one by one, not crawled as a package.
        (
            cd builtin-scripts
            shopt -s nullglob
            "$venv_python" -m mypy --strict --python-version 3.11 --cache-dir "$work/mypy-cache" lib/transitus_sysadmin tests linux/*.py inventory/*.py
        )
    fi
    if [ "$lint" = 1 ]; then
        make_venv "ruff==$RUFF_VERSION"
        echo "--- ruff $RUFF_VERSION (check and format --check)"
        # Lint a copy without executable bits: on a Windows bind mount every file looks executable (EXE002), and ruff writes no cache here.
        cp -r builtin-scripts "$work/builtin-scripts"
        find "$work/builtin-scripts" -type f -exec chmod 644 {} +
        (
            cd "$work/builtin-scripts"
            "$venv_python" -m ruff check --no-cache .
            "$venv_python" -m ruff format --check --no-cache .
        )
    fi
    exit 0
fi

echo "--- builtin-scripts unit tests"
PYTHONPATH="builtin-scripts/lib${PYTHONPATH:+:$PYTHONPATH}" "$python" -m unittest discover -s builtin-scripts/tests -t builtin-scripts -v
