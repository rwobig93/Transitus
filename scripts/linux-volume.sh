# Docker volume names for the Linux build scripts (sourced, not run): scripts/linux-check.sh,
# scripts/python-client-tests.sh and scripts/rdp-smartcard-e2e.sh. Cargo hashes workspace crates by their
# path relative to the workspace root, so two checkouts sharing one target volume silently reuse each
# other's artifacts; the name therefore carries a checksum of the checkout path.
#
# resolve_linux_volumes <source_dir> sets `volume` (holds target/) and `cargo_volume` (downloaded crates):
#   TRANSITUS_LINUX_TARGET_VOLUME set: that name, and "<name>-cargo"
#   otherwise: transitus-linux-target-<checksum of source_dir>, and the shared transitus-linux-target-cargo
# and prints both names to stderr.
resolve_linux_volumes() {
    local source_dir="$1"
    if [ -n "${TRANSITUS_LINUX_TARGET_VOLUME:-}" ]; then
        volume="$TRANSITUS_LINUX_TARGET_VOLUME"
        cargo_volume="${volume}-cargo"
    else
        volume="transitus-linux-target-$(printf '%s' "$source_dir" | cksum | cut -d' ' -f1)"
        cargo_volume="transitus-linux-target-cargo"
    fi
    echo "$0: target volume $volume, cargo cache volume $cargo_volume" >&2
}
