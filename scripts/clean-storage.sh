#!/usr/bin/env bash
# Reports and, only with --apply, removes regenerable Transitus build storage on a developer
# machine. Everything it can remove is rebuilt on demand: cargo incremental caches, the
# per-purpose Docker target volumes of the scripts in this directory, local test images and the
# Docker build cache. It never touches anything outside the repo target/ directory and
# Docker objects named transitus-* (or the project registry path), never a volume or image a
# container uses, and never an image pinned by digest in .gitlab-ci.yml or ci/*.yml.
#
# Usage: scripts/clean-storage.sh [--apply] [--all-target] [--include-defaults]
#                                 [--only GLOB] [--repo DIR]
#   (no flags)          dry run: list what would be removed, with sizes; changes nothing
#   --apply             remove the listed items
#   --all-target        also run `cargo clean` (the whole target/), not just incremental caches
#   --include-defaults  also remove the default volumes the scripts use (see DEFAULT_VOLUMES)
#   --only GLOB         limit Docker volumes and images to names matching GLOB (a shell
#                       pattern, e.g. 'transitus-p8-*'); the build cache is then left alone
#   --repo DIR          clean the target/ of another checkout or worktree (default: this repo)
# Image sizes include layers shared with other images, so they are upper bounds.
# Needs Docker for the Docker part; without it only target/ is handled.
#
# Removed with --apply, in this order:
#   1. target/*/incremental and target/*/*/incremental (all of target/ with --all-target)
#   2. Docker volumes named transitus-* that are not defaults and not in use
#   3. Docker images tagged transitus-*:* or <registry>/applications/transitus/*:* that are not
#      pinned and not used by a container (only the tag is removed, never by image id)
#   4. the Docker build cache (docker builder prune)
# On Windows the Docker Desktop disk image does not shrink by itself; see docs/dev/build.md.
set -euo pipefail

registry_path="registry.gitlab.wobig.tech/applications/transitus"

apply=0
all_target=0
include_defaults=0
only_glob=""
repo_root="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"

usage() {
    sed -n '/^# Usage:/,/^# Needs Docker/p' "${BASH_SOURCE[0]}" | sed 's/^# \{0,1\}//' >&2
}

while [ "$#" -gt 0 ]; do
    case "$1" in
        --apply) apply=1 ;;
        --all-target) all_target=1 ;;
        --include-defaults) include_defaults=1 ;;
        --only)
            if [ "$#" -lt 2 ]; then echo "$0: --only needs a GLOB" >&2; exit 2; fi
            only_glob="$2"
            shift
            ;;
        --repo)
            if [ "$#" -lt 2 ]; then echo "$0: --repo needs a DIR" >&2; exit 2; fi
            repo_root="$(cd "$2" && pwd)"
            shift
            ;;
        -h | --help) usage; exit 0 ;;
        *) echo "$0: unknown argument: $1" >&2; usage; exit 2 ;;
    esac
    shift
done

if [ ! -f "${repo_root}/Cargo.toml" ]; then
    echo "$0: ${repo_root} is not a Cargo workspace root" >&2
    exit 2
fi

# Default volumes of the scripts here: the shared cargo caches and toolchains, plus the volumes
# named by the environment overrides of the scripts (TRANSITUS_LINUX_TARGET_VOLUME and its -cargo
# sibling for linux-check.sh, python-client-tests.sh and rdp-smartcard-e2e.sh; FUZZ_TARGET_VOLUME
# for fuzz-docker.sh) and the fixed e2e targets (KRB5_E2E_TARGET, SCP_E2E_TARGET, SFTP_E2E_TARGET).
# The per-checkout target volumes (transitus-linux-target-<hash>, transitus-fuzz-target-<hash>)
# and the legacy unsuffixed transitus-linux-target and transitus-fuzz-target are ordinary idle
# volumes: swept when no container uses them, rebuilt cold on the next run.
DEFAULT_VOLUMES=(
    "transitus-linux-target-cargo"
    "transitus-fuzz-cargo"
    "transitus-fuzz-rustup"
    "${KRB5_E2E_TARGET:-transitus-krb5-target}"
    "${SCP_E2E_TARGET:-transitus-scp-target}"
    "${SFTP_E2E_TARGET:-transitus-sftp-target}"
)
if [ -n "${TRANSITUS_LINUX_TARGET_VOLUME:-}" ]; then
    DEFAULT_VOLUMES+=("$TRANSITUS_LINUX_TARGET_VOLUME" "${TRANSITUS_LINUX_TARGET_VOLUME}-cargo")
fi
if [ -n "${FUZZ_TARGET_VOLUME:-}" ]; then
    DEFAULT_VOLUMES+=("$FUZZ_TARGET_VOLUME")
fi

# Candidates: parallel arrays of "kind", "name" and size in bytes.
cand_kind=()
cand_name=()
cand_size=()
total_bytes=0
kept_notes=()

human() {
    awk -v b="$1" 'BEGIN {
        split("B kB MB GB TB", u, " "); i = 1
        while (b >= 1000 && i < 5) { b /= 1000; i++ }
        if (i == 1) printf "%d B", b; else printf "%.1f %s", b, u[i]
    }'
}

add_candidate() { # kind name bytes
    cand_kind+=("$1")
    cand_name+=("$2")
    cand_size+=("$3")
    total_bytes=$((total_bytes + $3))
}

name_selected() { # name; honours --only
    [ -z "$only_glob" ] && return 0
    # shellcheck disable=SC2254 # the glob is meant to be a pattern
    case "$1" in $only_glob) return 0 ;; esac
    return 1
}

is_default_volume() {
    local v
    for v in "${DEFAULT_VOLUMES[@]}"; do
        [ "$v" = "$1" ] && return 0
    done
    return 1
}

# Pinned digests, parsed from the CI files of the repo being cleaned.
pinned_digests() {
    (cd "$repo_root" && cat .gitlab-ci.yml ci/*.yml 2>/dev/null) |
        grep -o 'sha256:[0-9a-f]\{64\}' | sort -u
}

scan_target() {
    local target="${repo_root}/target" dir kb
    if [ ! -d "$target" ]; then
        kept_notes+=("target/: not present, nothing to do")
        return 0
    fi
    if [ "$all_target" -eq 1 ]; then
        kb="$(du -sk "$target" | cut -f1)"
        add_candidate target "$target (cargo clean)" $((kb * 1024))
        return 0
    fi
    while IFS= read -r dir; do
        kb="$(du -sk "$dir" | cut -f1)"
        add_candidate target "$dir" $((kb * 1024))
    done < <(find "$target" -mindepth 2 -maxdepth 3 -type d -name incremental -prune | sort)
}

scan_volumes() {
    local name size in_use
    # "docker system df -v" is the only place with per-volume sizes: NAME LINKS SIZE.
    while read -r name size; do
        name_selected "$name" || continue
        case "$name" in transitus-*) ;; *) continue ;; esac
        if [ "$include_defaults" -eq 0 ] && is_default_volume "$name"; then
            kept_notes+=("volume $name ($(human "$size")): default of the scripts, kept (--include-defaults removes it)")
            continue
        fi
        in_use="$(docker ps -a -q --filter "volume=${name}" | head -n 1)"
        if [ -n "$in_use" ]; then
            kept_notes+=("volume $name ($(human "$size")): in use by a container, kept")
            continue
        fi
        add_candidate volume "$name" "$size"
    done < <(docker system df -v 2>/dev/null | awk '
        function bytes(s,   n, u) {
            n = s + 0; u = s; sub(/^[0-9.]+/, "", u)
            if (u == "kB") n *= 1e3; else if (u == "MB") n *= 1e6
            else if (u == "GB") n *= 1e9; else if (u == "TB") n *= 1e12
            return int(n)
        }
        /^Local Volumes space usage:/ { on = 1; next }
        /^Build cache usage:/ { on = 0 }
        on && NF == 3 && $1 != "VOLUME" { printf "%s %d\n", $1, bytes($3) }')
}

scan_images() {
    local pins ref repo id size digests pinned in_use d
    pins="$(pinned_digests)"
    local used
    # Image names and full image ids of every container, running or not.
    used="$(docker ps -a -q | xargs -r docker inspect --format '{{.Config.Image}} {{.Image}}' 2>/dev/null || true)"
    while IFS= read -r ref; do
        repo="${ref%:*}"
        case "$ref" in *"<none>"*) continue ;; esac
        case "$repo" in transitus-* | "${registry_path}"/*) ;; *) continue ;; esac
        name_selected "$ref" || name_selected "$repo" || continue
        # One inspect: id, size in bytes, number of tags, then the repo digests.
        read -r id size tags digests < <(docker image inspect \
            --format '{{.Id}} {{.Size}} {{len .RepoTags}} {{range .RepoDigests}}{{.}} {{end}}' "$ref")
        digests="${id#sha256:} ${digests}"
        pinned=""
        for d in $(printf '%s\n' "$pins"); do
            case "$digests" in *"${d#sha256:}"*) pinned="$d" ;; esac
        done
        if [ -n "$pinned" ]; then
            kept_notes+=("image $ref ($(human "$size")): pinned by digest in the CI files, kept")
            continue
        fi
        # Used by name, or by id when this is the last tag of that image (rmi would then fail).
        if awk -v r="$ref" '$1 == r { f = 1 } END { exit !f }' <<<"$used" ||
            { [ "$tags" -le 1 ] && grep -qF "$id" <<<"$used"; }; then
            kept_notes+=("image $ref ($(human "$size")): used by a container, kept")
            continue
        fi
        add_candidate image "$ref" "$size"
    done < <(docker image ls --format '{{.Repository}}:{{.Tag}}')
}

scan_build_cache() {
    local size
    if [ -n "$only_glob" ]; then
        kept_notes+=("build cache: left alone because of --only")
        return 0
    fi
    size="$(docker system df --format '{{.Type}}|{{.Size}}' | awk -F'|' '$1 == "Build Cache" { print $2 }')"
    size="${size:-0B}"
    # Same units as above; only the total matters here.
    size="$(awk -v s="$size" 'BEGIN {
        n = s + 0; u = s; sub(/^[0-9.]+/, "", u)
        if (u == "kB") n *= 1e3; else if (u == "MB") n *= 1e6
        else if (u == "GB") n *= 1e9; else if (u == "TB") n *= 1e12
        printf "%d", n }')"
    if [ "$size" -gt 0 ]; then
        add_candidate cache "docker build cache" "$size"
    else
        kept_notes+=("build cache: empty")
    fi
}

echo "Repo: ${repo_root}"
if [ "$apply" -eq 1 ]; then echo "Mode: APPLY (removes the items listed below)"; else echo "Mode: dry run (nothing is changed; add --apply to remove)"; fi
echo

scan_target
if command -v docker >/dev/null 2>&1 && docker info >/dev/null 2>&1; then
    scan_volumes
    scan_images
    scan_build_cache
else
    kept_notes+=("docker: not available or not running, Docker objects skipped")
fi

if [ "$apply" -eq 1 ]; then echo "Removing:"; else echo "Would remove:"; fi
if [ "${#cand_name[@]}" -eq 0 ]; then
    echo "  (nothing)"
else
    for i in "${!cand_name[@]}"; do
        printf '  %-7s %10s  %s\n' "${cand_kind[$i]}" "$(human "${cand_size[$i]}")" "${cand_name[$i]}"
    done
fi
echo "Total: $(human "$total_bytes")"
echo
echo "Kept:"
if [ "${#kept_notes[@]}" -eq 0 ]; then
    echo "  (nothing)"
else
    printf '  %s\n' "${kept_notes[@]}"
fi

if [ "$apply" -eq 0 ]; then
    exit 0
fi

echo
echo "Removing..."
failed=0
for i in "${!cand_name[@]}"; do
    name="${cand_name[$i]}"
    case "${cand_kind[$i]}" in
        target)
            if [ "$all_target" -eq 1 ]; then
                (cd "$repo_root" && cargo clean) || failed=1
            else
                # Only a directory named incremental below this repo target/ is ever listed;
                # the guard keeps it that way.
                case "$name" in
                    "${repo_root}/target/"*/incremental) rm -rf -- "$name" || failed=1 ;;
                    *) echo "refusing to remove $name" >&2; failed=1 ;;
                esac
            fi
            ;;
        volume) docker volume rm "$name" >/dev/null || failed=1 ;;
        image) docker rmi "$name" >/dev/null || failed=1 ;;
        cache) docker builder prune --force >/dev/null || failed=1 ;;
    esac
    echo "  processed ${cand_kind[$i]} ${name}"
done
if [ "$failed" -ne 0 ]; then
    echo "Some items could not be removed (see errors above)." >&2
    exit 1
fi
echo "Done. Freed up to $(human "$total_bytes")."
