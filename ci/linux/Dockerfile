# syntax=docker/dockerfile:1.7
#
# Transitus Linux CI image: Rust toolchain + iced system deps + packaging tools.
# Built and pushed manually/on schedule (see ci/linux/build-image.md), not part of the
# application pipeline itself. Consumers are pinned by digest, not by floating tag.
#
# Base: Ubuntu 24.04 (glibc 2.39) via Microsoft Container Registry, not Docker Hub:
# no official Rust image is permitted off Docker Hub. Ubuntu 24.04 is supported until 2029
# (22.04 ends standard support in April 2027). AppImages and portable tarballs built in this
# image link against glibc 2.39, so that is the accepted floor on user systems; Ubuntu 22.04,
# Debian 12 (2.36) and RHEL 9 (2.34) are below it.
ARG BASE_IMAGE=mcr.microsoft.com/devcontainers/base:ubuntu-24.04
FROM ${BASE_IMAGE}

# Rust channel. Kept as a literal default (not read from /rust-toolchain.toml) because the
# documented build context is ci/linux (see build-image.md), so the repo-root file is not
# reachable here. Must be bumped in lockstep with /rust-toolchain.toml.
ARG RUST_VERSION=1.99.1

# Pinned cargo-tool versions. Bump here, not inline below.
ARG NEXTEST_VERSION=0.9.151
ARG CARGO_DENY_VERSION=0.20.2
ARG CARGO_AUDIT_VERSION=0.22.2
ARG GIT_CLIFF_VERSION=2.14.2
ARG CARGO_DEB_VERSION=3.8.0
ARG CARGO_CYCLONEDX_VERSION=0.5.9

# AppImage packaging tools. Both are pinned to a tagged release and to the sha256 of that
# release's asset, never the floating "continuous" tag whose asset upstream replaces in place;
# see ci/linux/build-image.md for the re-pin procedure.
ARG LINUXDEPLOY_VERSION=1-alpha-20251107-1
ARG APPIMAGETOOL_TAG=1.9.1

# Checksums, one ARG per pinned download, so a version bump and its checksum change together
# in a single diff. Sources recorded in ci/linux/build-image.md.
ARG NEXTEST_SHA256=6b284d6fde9670dfb6ee10ea9d9abbc85f95643d3f592472d420d82e257b3a6c
ARG CARGO_DENY_SHA256=9f12ed4c49936e09b48bf862b595cde2fe64fcbd9d74dfacac6131ca824c8d5f
ARG CARGO_AUDIT_SHA256=7fb9497f8594b389e5fce5ef9b92db08432996895b2e0c5a0167a69ed445c428
ARG GIT_CLIFF_SHA512=95b0c55ab3e351ca7c0285fbbde8f1e8c42906466a173e6884f5c7ca814523bda44cbd4ab26b0aa28cace4c02c5ee6b553e9742bd9d7df47a73b9ef58ea429a9
ARG CARGO_DEB_SHA256=c6bd0a4affaa232814cc615b2597457f1d44fdfe1c8ebd643f3a491a1f244040
ARG CARGO_CYCLONEDX_SHA256=9bd3e599314f50810c9d98b8b68a617ff9d3cc20873968d90b29d121f6b226ff
ARG LINUXDEPLOY_SHA256=c20cd71e3a4e3b80c3483cef793cda3f4e990aca14014d23c544ca3ce1270b4d
ARG APPIMAGETOOL_SHA256=ed4ce84f0d9caff66f50bcca6ff6f35aae54ce8135408b3fa33abfc3cb384eb0

# Python interpreter for the Python-backed script tests (python-build-standalone, CPython 3.12,
# the interpreter the packages bundle). Keep these three in step with
# packaging/python-runtime/manifest.toml (the Linux target); when bumping, take the checksum
# from the release's SHA256SUMS. The build context is ci/linux, so the manifest is not readable here.
ARG PYTHON_STANDALONE_RELEASE=20261026
ARG PYTHON_STANDALONE_ASSET=cpython-3.12.16+20261026-x86_64-unknown-linux-gnu-install_only_stripped.tar.gz
ARG PYTHON_STANDALONE_SHA256=ce4f6d0a6cfdb3bed6e44c2f9affd85943c76a42e25ad3a259002f31d6fb8a20

ENV DEBIAN_FRONTEND=noninteractive \
    RUSTUP_HOME=/usr/local/rustup \
    CARGO_HOME=/usr/local/cargo \
    PATH=/usr/local/cargo/bin:/usr/local/rustup/bin:$PATH \
    APPIMAGE_EXTRACT_AND_RUN=1

# System packages.
# - build-essential/pkg-config/libssl-dev: standard Rust linking + sys-crate build deps.
# - libxkbcommon-dev, libgtk-3-dev: the *only* apt packages iced's own CI installs to build
#   and test iced 0.14 on Ubuntu (checked at tag 0.14.0: .github/workflows/build.yml,
#   lint.yml, test.yml in https://github.com/iced-rs/iced). winit/wgpu load Wayland, X11,
#   Vulkan and GL at runtime via dlopen, not at link time, so no -dev packages for those are
#   needed to compile or run iced's (tiny-skia-backed) test suite. This is a deliberate
#   deviation from the plan's assumed wayland/vulkan/x11/fontconfig/GL -dev list; if a later
#   task needs to actually open a window (e.g. an xvfb smoke test), add runtime (non -dev)
#   packages then.
# - xz-utils: cargo-cyclonedx ships as .tar.xz.
# - file: gap discovered while verifying the AppImage packager end-to-end - appimagetool
#   refused to run at all ("file command is missing but required") without the `file(1)`
#   utility on PATH (observed with the continuous build; not re-checked for the pinned
#   APPIMAGETOOL_TAG release, so `file` stays).
# - desktop-file-utils: `desktop-file-validate`, to check packaging/appimage/transitus.desktop
#   against the desktop entry specification.
# - dbus-daemon: the private bus of the transitus-app logind test (a fake systemd-logind in
#   os_session/linux.rs); TRANSITUS_REQUIRE_DBUS=1 (set below) turns a missing daemon into a
#   test failure instead of a skip.
RUN apt-get update && apt-get install -y --no-install-recommends \
        ca-certificates \
        curl \
        git \
        build-essential \
        pkg-config \
        libssl-dev \
        libxkbcommon-dev \
        libgtk-3-dev \
        xz-utils \
        file \
        desktop-file-utils \
        dbus-daemon \
    && rm -rf /var/lib/apt/lists/*

# Rust toolchain via rustup, pinned to RUST_VERSION, matching /rust-toolchain.toml.
RUN curl --proto '=https' --tlsv1.2 -sSf https://sh.rustup.rs \
        -o /tmp/rustup-init.sh \
    && sh /tmp/rustup-init.sh -y --no-modify-path --profile minimal --default-toolchain none \
    && rm /tmp/rustup-init.sh \
    && rustup toolchain install "${RUST_VERSION}" --profile minimal --component clippy --component rustfmt \
    && rustup default "${RUST_VERSION}" \
    && chmod -R a+rwX /usr/local/rustup /usr/local/cargo

# cargo-nextest, cargo-deny, cargo-audit, git-cliff, cargo-cyclonedx: installed from pinned,
# checksum-verified prebuilt release binaries (musl static builds where published) rather
# than `cargo install --locked`, which would otherwise spend 5-10 minutes compiling each
# tool from source on every image rebuild for no benefit (we always want the latest patch
# behind a pin, never a from-source build).
RUN set -eux; \
    curl -fL -o /tmp/nextest.tar.gz \
        "https://github.com/nextest-rs/nextest/releases/download/cargo-nextest-${NEXTEST_VERSION}/cargo-nextest-${NEXTEST_VERSION}-x86_64-unknown-linux-musl.tar.gz"; \
    echo "${NEXTEST_SHA256}  /tmp/nextest.tar.gz" | sha256sum -c -; \
    tar -xzf /tmp/nextest.tar.gz -C /usr/local/cargo/bin cargo-nextest; \
    rm /tmp/nextest.tar.gz; \
    \
    curl -fL -o /tmp/cargo-deny.tar.gz \
        "https://github.com/EmbarkStudios/cargo-deny/releases/download/${CARGO_DENY_VERSION}/cargo-deny-${CARGO_DENY_VERSION}-x86_64-unknown-linux-musl.tar.gz"; \
    echo "${CARGO_DENY_SHA256}  /tmp/cargo-deny.tar.gz" | sha256sum -c -; \
    tar -xzf /tmp/cargo-deny.tar.gz -C /tmp; \
    install -Dm755 "/tmp/cargo-deny-${CARGO_DENY_VERSION}-x86_64-unknown-linux-musl/cargo-deny" /usr/local/cargo/bin/cargo-deny; \
    rm -rf /tmp/cargo-deny.tar.gz "/tmp/cargo-deny-${CARGO_DENY_VERSION}-x86_64-unknown-linux-musl"; \
    \
    curl -fL -o /tmp/cargo-audit.tgz \
        "https://github.com/rustsec/rustsec/releases/download/cargo-audit/v${CARGO_AUDIT_VERSION}/cargo-audit-x86_64-unknown-linux-musl-v${CARGO_AUDIT_VERSION}.tgz"; \
    echo "${CARGO_AUDIT_SHA256}  /tmp/cargo-audit.tgz" | sha256sum -c -; \
    tar -xzf /tmp/cargo-audit.tgz -C /tmp; \
    install -Dm755 "/tmp/cargo-audit-x86_64-unknown-linux-musl-v${CARGO_AUDIT_VERSION}/cargo-audit" /usr/local/cargo/bin/cargo-audit; \
    rm -rf /tmp/cargo-audit.tgz "/tmp/cargo-audit-x86_64-unknown-linux-musl-v${CARGO_AUDIT_VERSION}"; \
    \
    curl -fL -o /tmp/git-cliff.tar.gz \
        "https://github.com/orhun/git-cliff/releases/download/v${GIT_CLIFF_VERSION}/git-cliff-${GIT_CLIFF_VERSION}-x86_64-unknown-linux-musl.tar.gz"; \
    echo "${GIT_CLIFF_SHA512}  /tmp/git-cliff.tar.gz" | sha512sum -c -; \
    tar -xzf /tmp/git-cliff.tar.gz -C /tmp; \
    install -Dm755 "/tmp/git-cliff-${GIT_CLIFF_VERSION}/git-cliff" /usr/local/cargo/bin/git-cliff; \
    rm -rf /tmp/git-cliff.tar.gz "/tmp/git-cliff-${GIT_CLIFF_VERSION}"; \
    \
    curl -fL -o /tmp/cyclonedx.tar.xz \
        "https://github.com/CycloneDX/cyclonedx-rust-cargo/releases/download/cargo-cyclonedx-${CARGO_CYCLONEDX_VERSION}/cargo-cyclonedx-x86_64-unknown-linux-musl.tar.xz"; \
    echo "${CARGO_CYCLONEDX_SHA256}  /tmp/cyclonedx.tar.xz" | sha256sum -c -; \
    tar -xJf /tmp/cyclonedx.tar.xz -C /tmp; \
    install -Dm755 "/tmp/cargo-cyclonedx-x86_64-unknown-linux-musl/cargo-cyclonedx" /usr/local/cargo/bin/cargo-cyclonedx; \
    rm -rf /tmp/cyclonedx.tar.xz "/tmp/cargo-cyclonedx-x86_64-unknown-linux-musl"

# cargo-deb: upstream only publishes a .deb package (no bare tarball), so install it as one -
# apt resolves its runtime deps for us instead of us guessing them.
RUN set -eux; \
    curl -fL -o /tmp/cargo-deb.deb \
        "https://github.com/kornelski/cargo-deb/releases/download/v${CARGO_DEB_VERSION}/cargo-deb_${CARGO_DEB_VERSION}-1_amd64.deb"; \
    echo "${CARGO_DEB_SHA256}  /tmp/cargo-deb.deb" | sha256sum -c -; \
    apt-get update && apt-get install -y --no-install-recommends /tmp/cargo-deb.deb; \
    rm -rf /tmp/cargo-deb.deb /var/lib/apt/lists/*

# linuxdeploy and appimagetool are self-mounting AppImages. The Docker build/runtime has no
# FUSE, so both must run with APPIMAGE_EXTRACT_AND_RUN=1 (set globally above) or the
# --appimage-extract-and-run flag.
RUN set -eux; \
    curl -fL -o /usr/local/bin/linuxdeploy \
        "https://github.com/linuxdeploy/linuxdeploy/releases/download/${LINUXDEPLOY_VERSION}/linuxdeploy-x86_64.AppImage"; \
    echo "${LINUXDEPLOY_SHA256}  /usr/local/bin/linuxdeploy" | sha256sum -c -; \
    chmod +x /usr/local/bin/linuxdeploy; \
    \
    curl -fL -o /usr/local/bin/appimagetool \
        "https://github.com/AppImage/appimagetool/releases/download/${APPIMAGETOOL_TAG}/appimagetool-x86_64.AppImage"; \
    echo "${APPIMAGETOOL_SHA256}  /usr/local/bin/appimagetool" | sha256sum -c -; \
    chmod +x /usr/local/bin/appimagetool

# GitLab's Docker executor typically runs job containers as root and creates /builds itself,
# so this image keeps the default root user rather than adding a build user - matching most
# published CI base images (e.g. rust:slim) and avoiding UID-mapping friction against a
# runner-provisioned /builds mount. Full runner/token hardening is not done here.

WORKDIR /work

# --- Appended for packaging: cargo-about, for `xtask third-party-notices` / `xtask
# package <kind>` to generate THIRD-PARTY-NOTICES from the workspace's Rust dependency tree.
# The original tool list did not include it (a gap, not present in the base
# image this block was appended to); added here rather than in the ARG/checksum blocks above
# so the addition is a single self-contained diff. Same pinned, checksum-verified
# prebuilt-binary pattern as nextest/cargo-deny/cargo-audit/git-cliff/cargo-cyclonedx above:
# a musl static build, not `cargo install --locked`, to avoid a from-source compile on every
# image rebuild. Version and checksum recorded in ci/linux/build-image.md's re-pin procedure.
ARG CARGO_ABOUT_VERSION=0.9.3
ARG CARGO_ABOUT_SHA256=3ad1e94ea1e63d69d1961f4fb15ccbbe9575d906111f96d2cb4dce6df48f71b4

RUN set -eux; \
    curl -fL -o /tmp/cargo-about.tar.gz \
        "https://github.com/EmbarkStudios/cargo-about/releases/download/${CARGO_ABOUT_VERSION}/cargo-about-${CARGO_ABOUT_VERSION}-x86_64-unknown-linux-musl.tar.gz"; \
    echo "${CARGO_ABOUT_SHA256}  /tmp/cargo-about.tar.gz" | sha256sum -c -; \
    tar -xzf /tmp/cargo-about.tar.gz -C /tmp; \
    install -Dm755 "/tmp/cargo-about-${CARGO_ABOUT_VERSION}-x86_64-unknown-linux-musl/cargo-about" /usr/local/cargo/bin/cargo-about; \
    rm -rf /tmp/cargo-about.tar.gz "/tmp/cargo-about-${CARGO_ABOUT_VERSION}-x86_64-unknown-linux-musl"

# --- Appended for the release pipeline: minisign and glab, for ci/release.yml's
# sign-manifest (minisign -S/-V) and publish-release (minisign -V, glab release create) jobs.
# Neither was in the image before this item. Same pinned, checksum-verified prebuilt-binary
# pattern as the tools above, no from-source builds.
# - minisign 0.12 (latest release, 2025-01-15): static Linux build from
#   https://github.com/jedisct1/minisign/releases/tag/0.12. The pinned sha256 was computed
#   on 2026-09-28 from the downloaded asset after verifying its upstream .minisig with the
#   minisign author's published key RWQf6LRCGA9i53mlYecO4IzT51TGPpvWucNSCh1CBM0QTaLn73Y7GFO3
#   (https://jedisct1.github.io/minisign/).
# - glab 1.128.0 (latest release, 2026-11-03): sha256 taken from the release's own
#   checksums.txt (https://gitlab.com/gitlab-org/cli/-/releases/v1.128.0) and matched
#   against the downloaded asset on 2026-11-07. `release-cli` is deprecated in favour of
#   `glab release create` (https://docs.gitlab.com/cli/release/create/).
ARG MINISIGN_VERSION=0.12
ARG MINISIGN_SHA256=9a599b48ba6eb7b1e80f12f36b94ceca7c00b7a5173c95c3efc88d9822957e73
ARG GLAB_VERSION=1.128.0
ARG GLAB_SHA256=bc024819e7598b19429a199cd87f640d98b2b67416d8ad796f19e4260b57a7c7

RUN set -eux; \
    curl -fL -o /tmp/minisign.tar.gz \
        "https://github.com/jedisct1/minisign/releases/download/${MINISIGN_VERSION}/minisign-${MINISIGN_VERSION}-linux.tar.gz"; \
    echo "${MINISIGN_SHA256}  /tmp/minisign.tar.gz" | sha256sum -c -; \
    tar -xzf /tmp/minisign.tar.gz -C /tmp minisign-linux/x86_64/minisign; \
    install -Dm755 /tmp/minisign-linux/x86_64/minisign /usr/local/bin/minisign; \
    rm -rf /tmp/minisign.tar.gz /tmp/minisign-linux; \
    \
    curl -fL -o /tmp/glab.tar.gz \
        "https://gitlab.com/gitlab-org/cli/-/releases/v${GLAB_VERSION}/downloads/glab_${GLAB_VERSION}_linux_amd64.tar.gz"; \
    echo "${GLAB_SHA256}  /tmp/glab.tar.gz" | sha256sum -c -; \
    mkdir -p /tmp/glab; \
    tar -xzf /tmp/glab.tar.gz -C /tmp/glab bin/glab; \
    install -Dm755 /tmp/glab/bin/glab /usr/local/bin/glab; \
    rm -rf /tmp/glab.tar.gz /tmp/glab

# --- Appended for the smart card service: libpcsclite-dev and softhsm2, for
# transitus-smartcard's build (the `pcsc` crate links libpcsclite via pkg-config on Linux) and
# its own SoftHSM2-backed PKCS#11 test (crates/transitus-smartcard/tests/softhsm.rs). Unpinned
# apt packages, matching this Dockerfile's existing apt-get block above (no version/checksum
# pin for anything installed via apt, unlike the prebuilt-binary tools further up) -
# SoftHSM2 and libpcsclite-dev on Ubuntu 24.04 (noble).
# pcscd itself is deliberately not installed: the SoftHSM2 test talks to libsofthsm2.so
# directly as a PKCS#11 module and never goes through the PC/SC resource manager, and no
# reader-facing pcsc.rs test needs a running pcscd in CI (there is no reader to expose).
# TRANSITUS_REQUIRE_SOFTHSM=1 turns "no SoftHSM2 module found by auto-discovery" from a loud
# skip into a hard test failure, so a broken/removed install in this image cannot silently
# stop the SoftHSM2 test from running.
RUN apt-get update && apt-get install -y --no-install-recommends \
        libpcsclite-dev \
        softhsm2 \
    && rm -rf /var/lib/apt/lists/*

ENV TRANSITUS_REQUIRE_SOFTHSM=1

# The logind test of transitus-app (os_session/linux.rs) starts a private dbus-daemon; with this
# set a missing daemon fails the test instead of printing SKIPPED.
ENV TRANSITUS_REQUIRE_DBUS=1

# --- Python interpreter for transitus-script's Python tests (python::tests and transitus-cli
# tests/run_script.rs), which need CPython 3.11+, so they use this pinned interpreter rather than a distribution python3.
# Same pinned, checksum-verified prebuilt-binary pattern as the tools above. The archive root
# is `python/`, so extracting to /opt gives /opt/python/bin/python3.
# TRANSITUS_PYTHON points the tests at it and TRANSITUS_REQUIRE_PYTHON=1 makes a missing or
# broken interpreter fail the tests instead of skipping them.
RUN set -eux; \
    curl -fL --retry 3 -o /tmp/python.tar.gz \
        "https://github.com/astral-sh/python-build-standalone/releases/download/${PYTHON_STANDALONE_RELEASE}/${PYTHON_STANDALONE_ASSET}"; \
    echo "${PYTHON_STANDALONE_SHA256}  /tmp/python.tar.gz" | sha256sum -c -; \
    tar -xzf /tmp/python.tar.gz -C /opt; \
    rm /tmp/python.tar.gz; \
    /opt/python/bin/python3 --version

ENV TRANSITUS_PYTHON=/opt/python/bin/python3 \
    TRANSITUS_REQUIRE_PYTHON=1

# --- Appended for FIDO security keys: libudev-dev, for transitus-ssh's CTAP2-over-HID
# backend. ctap-hid-fido2 3.6.0 forces hidapi's `linux-static-hidraw` feature, whose build
# script compiles hidapi's C hidraw backend and links libudev via pkg-config (no pure-Rust
# hidapi backend can be selected through ctap-hid-fido2). Unpinned apt package, matching the
# blocks above. Runtime needs only libudev1, present on every systemd-based distribution.
RUN apt-get update && apt-get install -y --no-install-recommends \
        libudev-dev \
    && rm -rf /var/lib/apt/lists/*

# --- Appended for RDP audio output: libasound2-dev, for transitus-rdp's playback backend
# (ironrdp-rdpsnd-native -> cpal -> alsa-sys, which links libasound via pkg-config on Linux).
# Unpinned apt package, matching the blocks above. Runtime needs libasound2t64, which every
# desktop install has (PipeWire and PulseAudio play through its plugins).
RUN apt-get update && apt-get install -y --no-install-recommends \
        libasound2-dev \
    && rm -rf /var/lib/apt/lists/*
