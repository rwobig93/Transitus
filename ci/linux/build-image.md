# Building and publishing the Linux CI image

Audience: maintainers

This page covers building the Linux CI image and pushing it to the project registry. The image is built and pushed manually or on a schedule, separately from application CI
It is not triggered by every commit
On a merge request that changes `ci/linux`, the `ci-linux-image` job (`ci/linux-image.yml`) builds and pushes it with kaniko and prints the digest to pin; buildah cannot run on the unprivileged `general` runners (Docker's default seccomp profile refuses its user namespace), see the header of `ci/linux-image.yml`

## Prerequisites

- Docker (or a compatible builder) with access to `mcr.microsoft.com` and `github.com`
- Push access to `registry.gitlab.wobig.tech/applications/transitus`, plus `docker login registry.gitlab.wobig.tech` completed beforehand

## Build

Run from the repository root:

```bash
docker build -t registry.gitlab.wobig.tech/applications/transitus/ci-linux:<tag> ci/linux
```

`<tag>` is a human-readable label (for example a date such as `2026-09-28` or the Rust channel such as `1.99.1`), not `latest`
The build context is `ci/linux`, so the Dockerfile cannot read the repository-root `rust-toolchain.toml` directly
Its `RUST_VERSION` build arg is a literal default that must be bumped by hand alongside `rust-toolchain.toml` (see the comment above `ARG RUST_VERSION` in `ci/linux/Dockerfile`)

## Push

```bash
docker push registry.gitlab.wobig.tech/applications/transitus/ci-linux:<tag>
```

After pushing, resolve the digest for pinning:

```bash
docker inspect --format='{{index .RepoDigests 0}}' registry.gitlab.wobig.tech/applications/transitus/ci-linux:<tag>
```

## Consumer pinning convention

CI jobs pin the image by digest, never by a floating tag:

```yaml
image: registry.gitlab.wobig.tech/applications/transitus/ci-linux@sha256:<digest>
```

When this image is rebuilt with newer tool versions, update the pinned digest in each consuming job definition as a deliberate, reviewed change - do not let jobs silently pick up a new image build

## Local verification (no push)

To build and smoke-test the image without touching the registry:

```bash
docker build -t transitus-ci-linux:local -f ci/linux/Dockerfile ci/linux
docker run --rm transitus-ci-linux:local rustc --version
docker run --rm transitus-ci-linux:local cargo clippy --version
docker run --rm transitus-ci-linux:local cargo nextest --version
docker run --rm transitus-ci-linux:local cargo deny --version
docker run --rm transitus-ci-linux:local cargo deb --version
docker run --rm transitus-ci-linux:local linuxdeploy --appimage-extract-and-run --version
docker run --rm transitus-ci-linux:local appimagetool --appimage-extract-and-run --version
docker run --rm transitus-ci-linux:local cargo about --version
docker run --rm transitus-ci-linux:local file --version
docker run --rm transitus-ci-linux:local desktop-file-validate --help
docker run --rm transitus-ci-linux:local sh -c 'command -v dbus-daemon; echo "$TRANSITUS_REQUIRE_DBUS"'
docker run --rm transitus-ci-linux:local /opt/python/bin/python3 --version
docker run --rm transitus-ci-linux:local sh -c 'echo "$TRANSITUS_PYTHON $TRANSITUS_REQUIRE_PYTHON"'
docker run --rm transitus-ci-linux:local minisign -v
docker run --rm transitus-ci-linux:local glab --version
docker run --rm transitus-ci-linux:local flatpak --version
docker run --rm transitus-ci-linux:local appstreamcli compose --help
docker run --rm transitus-ci-linux:local ls /opt/pcsc-lite/lib
```

`rustc --version` output must contain the channel pinned in `/rust-toolchain.toml`

## Pinned versions and sources

| Tool | Version | Source checked |
|---|---|---|
| Base image | `mcr.microsoft.com/devcontainers/base:ubuntu-24.04`, pinned by the digest of its multi-arch index (`sha256:d94c97dd...6eae`, resolved 2026-11-20 with `docker buildx imagetools inspect`); `xtask lint` fails on a base image without a digest | [devcontainers/images](https://github.com/devcontainers/images), tag list at `https://mcr.microsoft.com/v2/devcontainers/base/tags/list` |
| Rust | 1.99.1 | `/rust-toolchain.toml` |
| rustup-init | 1.29.3, the versioned binary from `static.rust-lang.org`, pinned by sha256 | `https://static.rust-lang.org/rustup/archive/1.29.3/x86_64-unknown-linux-gnu/rustup-init.sha256`, matched against the downloaded binary on 2026-11-20 |
| cargo-nextest | 0.9.151 | [nextest-rs/nextest releases](https://github.com/nextest-rs/nextest/releases/tag/cargo-nextest-0.9.151) |
| cargo-deny | 0.20.2 | [EmbarkStudios/cargo-deny releases](https://github.com/EmbarkStudios/cargo-deny/releases/tag/0.20.2) |
| cargo-deb | 3.8.0 | [kornelski/cargo-deb releases](https://github.com/kornelski/cargo-deb/releases/tag/v3.8.0) |
| linuxdeploy | `1-alpha-20251107-1` (dated release, not `continuous`) | [linuxdeploy/linuxdeploy releases](https://github.com/linuxdeploy/linuxdeploy/releases/tag/1-alpha-20251107-1) |
| appimagetool | `1.9.1` (tagged release, not `continuous`), pinned by asset sha256 | [AppImage/appimagetool releases](https://github.com/AppImage/appimagetool/releases/tag/1.9.1) |
| cargo-about | 0.9.3 | [EmbarkStudios/cargo-about releases](https://github.com/EmbarkStudios/cargo-about/releases/tag/0.9.3) |
| file | apt package, no separate version pin | Ubuntu 24.04 `file` package (installed alongside the other apt packages above; appimagetool needed it when observed with the continuous build, not re-checked for the pinned release) |
| desktop-file-utils | apt package, no separate version pin | Ubuntu 24.04 `desktop-file-utils` package (provides `desktop-file-validate`) |
| dbus-daemon | apt package, no separate version pin; `TRANSITUS_REQUIRE_DBUS=1` is set | Ubuntu 24.04 `dbus-daemon` package (the private bus of the transitus-app logind test) |
| libasound2-dev | apt package, no separate version pin | Ubuntu 24.04 `libasound2-dev` package (ALSA headers and pkg-config file; `alsa-sys` links libasound for RDP audio output through cpal) |
| Python | CPython 3.12.16 from python-build-standalone release `20261026` (`install_only_stripped` Linux asset), pinned by asset sha256, installed to `/opt/python`; `TRANSITUS_PYTHON` and `TRANSITUS_REQUIRE_PYTHON=1` are set | [python-build-standalone releases](https://github.com/astral-sh/python-build-standalone/releases/tag/20261026) |
| minisign | 0.12 | [jedisct1/minisign releases](https://github.com/jedisct1/minisign/releases/tag/0.12) |
| glab | 1.128.0 | [gitlab-org/cli releases](https://gitlab.com/gitlab-org/cli/-/releases/v1.128.0) |
| flatpak, appstream-compose, meson, ninja-build, flex, xz-utils | apt packages, no separate version pin | Ubuntu 24.04 packages (they pack the Flatpak bundle and build pcsc-lite) |
| pcsc-lite | 2.5.5, built from the release archive, pinned by sha256, client libraries in `/opt/pcsc-lite` | [pcsclite.apdu.fr](https://pcsclite.apdu.fr/files/), hash computed from the downloaded archive |

All checksums are recorded as `ARG …_SHA256`/`…_SHA512` values in `ci/linux/Dockerfile` next to the version they verify
They were computed by downloading each asset and comparing against the publisher's own checksum file where one exists (nextest, cargo-deny, cargo-about: `.sha256`; glab: `checksums.txt`)
cargo-deb, linuxdeploy, appimagetool and minisign publish no separate checksum file, so their pinned hash is self-computed from the exact asset downloaded on 2026-09-28 - re-verify against the same URL if you ever regenerate this table (minisign's asset was additionally checked against its own `.minisig` signature - see the comment above `ARG MINISIGN_VERSION` in `ci/linux/Dockerfile`)
`file` is installed from the Ubuntu 24.04 apt repository, not a pinned upstream release, so it has no checksum to track here

### Re-pinning appimagetool

`appimagetool` is pinned to a tagged GitHub release; never use the rolling `continuous` tag, whose asset upstream replaces in place (its hash changed under the old pin and broke the image build)
The current pin is `1.9.1` (published 2025-11-18); its `appimagetool-x86_64.AppImage` was downloaded and hashed on 2026-10-07 (`ed4ce84f...eb0`), matching the digest GitHub lists for that asset
The release publishes no checksum file or signature, so GitHub's asset digest is the only independent cross-check
To bump it:

1. Pick the newest tagged release at `https://github.com/AppImage/appimagetool/releases`
2. Download `https://github.com/AppImage/appimagetool/releases/download/<tag>/appimagetool-x86_64.AppImage` and compute `sha256sum` on the download; compare it with the asset digest GitHub shows for that release
3. Update `APPIMAGETOOL_TAG` and `APPIMAGETOOL_SHA256` together in `ci/linux/Dockerfile` and the table row above
4. Rebuild the image, run `appimagetool --appimage-extract-and-run --version` and `cargo xtask package appimage --version 0.0.0-dev` inside it (`xtask/src/commands/package/appimage.rs` calls `appimagetool <appdir> <out.AppImage>` with `APPIMAGE_EXTRACT_AND_RUN=1`), then push it and bump the digest in `CI_LINUX_IMAGE` in `.gitlab-ci.yml` as described above

### Re-pinning Python

The three `PYTHON_STANDALONE_*` build args in `ci/linux/Dockerfile` must stay in step with the Linux target in `packaging/python-runtime/manifest.toml` (release, asset name and sha256), because the build context `ci/linux` cannot read the manifest
When bumping, take the asset checksum from the release's `SHA256SUMS` on the release page, update the manifest and the Dockerfile together, and rebuild the image
`TRANSITUS_REQUIRE_PYTHON=1` makes `test:linux` fail instead of skipping when the interpreter is missing or older than 3.11
`TRANSITUS_REQUIRE_DBUS=1` makes the transitus-app logind test fail instead of printing `SKIPPED: no dbus-daemon` when the `dbus-daemon` package is missing from the image

### Re-pinning pcsc-lite

The image builds the PC/SC client library that the Flatpak bundle carries. The two `PCSC_LITE_*` build args in `ci/linux/Dockerfile` must stay in step with the `pcsc-lite` module of `packaging/flatpak/tech.wobig.Transitus.yml`
To bump it:

1. Download `https://pcsclite.apdu.fr/files/pcsc-lite-<version>.tar.xz` and compute its `sha256sum`
2. Update the module's URL and hash, both build args and the table row above together
3. Rebuild the image, check that `ls /opt/pcsc-lite/lib` lists `libpcsclite.so.1` and `libpcsclite_real.so.1`, then bump the digest in `CI_LINUX_IMAGE` as described above

### iced system dependencies

`libxkbcommon-dev` and `libgtk-3-dev` are the only apt packages iced's own CI installs to build and test iced (checked at git tag `0.14.0` in `iced-rs/iced`: `.github/workflows/build.yml`, `lint.yml`, `test.yml`)
winit/wgpu load Wayland, X11, Vulkan and GL libraries at runtime via `dlopen`, not at link time, so no further `-dev` packages are required to compile or run iced's (tiny-skia-backed) test suite
This deliberately differs from the originally assumed wayland/vulkan/x11/fontconfig/GL `-dev` list - see the comment in `ci/linux/Dockerfile` for detail
To open a window (for example an `xvfb`-based smoke test), add the relevant runtime, non-`-dev` packages at that point
