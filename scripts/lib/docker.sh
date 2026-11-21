# Docker helpers for the scripts that build or test inside the CI Rust image (sourced, not run).
#
#   RUST_IMAGE         the Rust image every such script defaults to; set it before sourcing to
#                      override, or per script through that script's own image variable
#   DOCKER_SOURCE_DIR  the repository root as the Docker client wants a bind mount source (the
#                      Windows form under Git Bash, the plain path elsewhere)
#
# docker_rust_run <target_volume> <script> [docker run option...] replaces the calling shell with
# a container that mounts the repository read-only at /src, the named volume at /target
# (CARGO_TARGET_DIR) and runs `bash /src/scripts/<script> --inside` there, with the extra
# `docker run` options placed before the image.

RUST_IMAGE="${RUST_IMAGE:-public.ecr.aws/docker/library/rust:1.99.1-bookworm}"
DOCKER_SOURCE_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && (pwd -W 2>/dev/null || pwd))"

docker_rust_run() {
    local target_volume="$1" script="$2"
    shift 2
    # Git Bash rewrites container paths (/src, /target) unless told not to.
    MSYS_NO_PATHCONV=1 exec docker run --rm \
        -v "${DOCKER_SOURCE_DIR}:/src:ro" \
        -v "${target_volume}:/target" \
        -e CARGO_TARGET_DIR=/target -e SRC=/src \
        "$@" \
        -w /src "${RUST_IMAGE}" \
        bash "/src/scripts/${script}" --inside
}
