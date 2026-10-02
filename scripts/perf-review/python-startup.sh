#!/usr/bin/env bash
# Python interpreter start-to-exit time and peak RSS (11-2, T10c/T10d): a bare `pass` script
# and a script importing the `transitus` client package from this checkout. Needs GNU time
# (/usr/bin/time) and a Python 3.11+ in TRANSITUS_PYTHON or on PATH as python3. Linux only;
# prints one PERF line.
#
# The import figure includes reading the package from wherever this checkout lives: from a
# Docker Desktop bind mount it is dominated by file sharing latency, so compare it only with
# runs from the same place (copy the package to a local folder to take that out).
#
# Usage:   scripts/perf-review/python-startup.sh [runs]
set -euo pipefail

repo_root="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
python="${TRANSITUS_PYTHON:-python3}"
runs="${1:-20}"
client="$repo_root/examples/python"
version="$("$python" --version 2>&1)"

median() { printf '%s\n' "$@" | sort -n | awk '{ a[NR] = $1 } END { print a[int((NR + 1) / 2)] }'; }
maximum() { printf '%s\n' "$@" | sort -n | tail -n 1; }

# measure <label> <python code>: sets <label>_times / <label>_rss arrays.
measure() {
    local label="$1" code="$2" line
    local -a times=() rss=()
    for _ in $(seq 1 "$runs"); do
        line="$(/usr/bin/time -f '%e %M' "$python" -c "$code" 2>&1 >/dev/null | tail -n 1)"
        times+=("${line% *}")
        rss+=("${line#* }")
    done
    printf '%s_median_s=%s %s_max_s=%s %s_median_rss_kib=%s %s_max_rss_kib=%s ' \
        "$label" "$(median "${times[@]}")" "$label" "$(maximum "${times[@]}")" \
        "$label" "$(median "${rss[@]}")" "$label" "$(maximum "${rss[@]}")"
}

bare="$(measure bare 'pass')"
imported="$(measure import "import sys; sys.path.insert(0, '$client'); import transitus")"
echo "PERF python_interpreter os=linux version=\"$version\" runs=$runs ${bare}${imported}"
