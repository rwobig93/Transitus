#!/usr/bin/env bash
# IME review runner for Linux desktops (12-58): prints the input method environment, writes it
# with a results template to a new output folder and starts the app with the IME trace on.
# The steps and the expected results are in docs/dev/ime-review.md; the Windows counterpart is
# scripts/ime-review/run.ps1.
#
# Usage:   scripts/ime-review/run.sh [options]
#   --platform <label>   matrix row for the results template, e.g. "GNOME Wayland + IBus"
#   --connect <target>   ssh:<host>:<port> or telnet:<host>:<port>, opened at startup (debug builds)
#   --binary <path>      a built transitus binary; default: cargo build -p transitus-app (debug)
#   --x11                start the app on X11 inside a Wayland session (WAYLAND_DISPLAY unset)
#   --env-only           print the environment and write the template, do not start the app
# Environment:
#   IME_REVIEW_OUT_DIR   parent output folder, default target/ime-review
set -euo pipefail

repo_root="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
cd "$repo_root"

platform="Linux (fill in desktop + input method)"
connect=""
binary=""
force_x11=0
env_only=0
while [ "$#" -gt 0 ]; do
    case "$1" in
        --platform) platform="$2"; shift 2 ;;
        --connect) connect="$2"; shift 2 ;;
        --binary) binary="$2"; shift 2 ;;
        --x11) force_x11=1; shift ;;
        --env-only) env_only=1; shift ;;
        -h | --help) sed -n '2,15p' "$0"; exit 0 ;;
        *) echo "unknown option: $1 (see --help)" >&2; exit 2 ;;
    esac
done

out="${IME_REVIEW_OUT_DIR:-target/ime-review}/$(uname -n)-$(date +%Y%m%d-%H%M%S)"
mkdir -p "$out"

# version_of <command> [args...]: first line of the command's output, or "not installed".
version_of() {
    if command -v "$1" >/dev/null 2>&1; then
        "$@" 2>&1 | head -n 1 || true
    else
        echo "not installed"
    fi
}

print_environment() {
    echo "date: $(date -u +%Y-%m-%dT%H:%M:%SZ)"
    echo "os: $( (. /etc/os-release 2>/dev/null && echo "${PRETTY_NAME:-unknown}") || echo unknown) ($(uname -r))"
    for var in XDG_SESSION_TYPE XDG_CURRENT_DESKTOP DESKTOP_SESSION WAYLAND_DISPLAY \
        WAYLAND_SOCKET DISPLAY XMODIFIERS GTK_IM_MODULE QT_IM_MODULE SDL_IM_MODULE; do
        echo "$var=${!var-<unset>}"
    done
    echo "forced X11 for the app: $([ "$force_x11" = 1 ] && echo yes || echo no)"
    echo "gnome-shell: $(version_of gnome-shell --version)"
    echo "kwin_wayland: $(version_of kwin_wayland --version)"
    echo "plasmashell: $(version_of plasmashell --version)"
    echo "ibus: $(version_of ibus version)"
    echo "ibus engine: $(version_of ibus engine)"
    echo "fcitx5: $(version_of fcitx5 --version)"
    echo "fcitx5 current input method: $(version_of fcitx5-remote -n)"
}

print_environment | tee "$out/environment.txt"
template="$(cat scripts/ime-review/results-template.md)"
template="${template//"{{PLATFORM}}"/"$platform"}"
template="${template//"{{DATE}}"/"$(date +%Y-%m-%d)"}"
printf '%s\n' "$template" >"$out/results.md"
echo "== results template: $out/results.md"
[ "$env_only" = 0 ] || exit 0

if [ -z "$binary" ]; then
    cargo build --locked -p transitus-app
    binary="target/debug/transitus"
fi

app_env=(TRANSITUS_DEBUG_IME=1 "TRANSITUS_DEBUG_IME_OUT=$out/ime-trace.txt")
[ -z "$connect" ] || app_env+=("TRANSITUS_DEV_QUICK_CONNECT=$connect")
unset_env=()
[ "$force_x11" = 0 ] || unset_env=(-u WAYLAND_DISPLAY -u WAYLAND_SOCKET)

echo "== starting $binary; press Ctrl+Shift+F12 in a terminal after each step"
status=0
env "${unset_env[@]}" "${app_env[@]}" "$binary" >"$out/app.log" 2>&1 || status=$?
echo "== app exited ($status); trace: $out/ime-trace.txt, log: $out/app.log"
exit "$status"
