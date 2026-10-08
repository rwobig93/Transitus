# syntax=docker/dockerfile:1.7
#
# TigerVNC test server with classic VNC authentication for the transitus-rfb interop jobs
# (ci/vnc-interop.yml, `vnc-interop:tigervnc-auth`). The third-party TigerVNC image there only
# offers security type None; this one covers the DES challenge against a real TigerVNC.
#
# CI-INTERNAL ONLY: never run this image outside a pipeline network and never publish it
# publicly. The password below is a TEST-ONLY value baked into the image on purpose; it
# protects nothing and must never be reused anywhere else.
#
# One Xvnc display (:0, 1280x800x24) on 5900 with `-SecurityTypes VncAuth`, password "hunter2".
# Debian 12 ships TigerVNC 1.12, the first release with the Extended Clipboard pseudo-encoding;
# the apt pin below keeps the build on that series. Clipboard is accepted and sent in both
# directions.
#
# Base: Debian 12 (bookworm) slim from Microsoft's mirror of the Docker library images on MCR,
# not Docker Hub (same non-Docker-Hub policy as ci/linux/Dockerfile), pinned by index digest
# (tag `bookworm-slim`, checked 2026-10-07). Re-pin with
#   docker buildx imagetools inspect mcr.microsoft.com/mirror/docker/library/debian:bookworm-slim
# Other apt packages float with the Debian archive; the pushed image itself is what CI pins by
# digest (see ci/vnc-interop.yml).
ARG BASE_IMAGE=mcr.microsoft.com/mirror/docker/library/debian:bookworm-slim@sha256:b4aa902587c2e61ce789849cb54c332b0400fe27b1ee33af4669e1f7e7c3e22f
FROM ${BASE_IMAGE}

ENV DEBIAN_FRONTEND=noninteractive \
    VNC_GEOMETRY=1280x800 \
    VNC_PASSWORD=hunter2

# tigervnc-standalone-server: Xvnc; tigervnc-tools: vncpasswd (obscures the password into the
# rfbauth file; it is not in tigervnc-common).
RUN apt-get update \
    && apt-get install -y --no-install-recommends \
        'tigervnc-standalone-server=1.12.*' 'tigervnc-tools=1.12.*' \
    && rm -rf /var/lib/apt/lists/* \
    && mkdir -p /etc/vnc /tmp/.X11-unix \
    && chmod 1777 /tmp/.X11-unix \
    && printf '%s\n' "$VNC_PASSWORD" | vncpasswd -f > /etc/vnc/passwd \
    && chmod 0600 /etc/vnc/passwd

COPY <<'ENTRYPOINT' /usr/local/bin/start-tigervnc.sh
#!/bin/sh
set -eu
exec Xvnc :0 -geometry "$VNC_GEOMETRY" -depth 24 -rfbport 5900 \
    -SecurityTypes VncAuth -rfbauth /etc/vnc/passwd \
    -AcceptCutText -SendCutText -AlwaysShared -ac
ENTRYPOINT
RUN chmod 0755 /usr/local/bin/start-tigervnc.sh

# Healthy once the server answers with an RFB banner (honoured by `docker run`; buildah only
# keeps it with `--format docker`, and the CI jobs wait for the banner themselves).
HEALTHCHECK --interval=2s --timeout=3s --start-period=5s --retries=30 \
    CMD bash -c 'exec 3<>/dev/tcp/127.0.0.1/5900; head -c 4 <&3 | grep -q RFB'

EXPOSE 5900
ENTRYPOINT ["/usr/local/bin/start-tigervnc.sh"]
