# syntax=docker/dockerfile:1.7
#
# TigerVNC test server with classic VNC authentication for the transitus-rfb interop jobs
# (ci/vnc-interop.yml, `vnc-interop:tigervnc-auth` and `vnc-interop:tigervnc`). VNC_SECURITY_TYPES
# selects classic VNC auth (the DES challenge, default) or None.
#
# CI-INTERNAL ONLY: never run this image outside a pipeline network and never publish it
# publicly. The password below is a TEST-ONLY value baked into the image on purpose; it
# protects nothing and must never be reused anywhere else.
#
# One Xvnc display (:0, 1280x800x24) on 5900 with `-SecurityTypes $VNC_SECURITY_TYPES` (default
# VncAuth, password "hunter2"; `vnc-interop:tigervnc` sets it to None).
# Debian 12 ships TigerVNC 1.12, the first release with the Extended Clipboard pseudo-encoding;
# the apt pin below keeps the build on that series. Clipboard is accepted and sent in both
# directions.
#
# The healthcheck opens an unauthenticated connection every 2 s, so the connection blacklist is
# switched off (`-BlacklistThreshold`); otherwise Xvnc would refuse 127.0.0.1 after a few tries.
#
# Server-to-client clipboard: Xvnc only forwards selection changes to its clients while
# `vncconfig` runs, so the entrypoint starts `vncconfig -nowin` and a background loop that sets
# the CLIPBOARD selection to the fixed text `transitus-server-clipboard` (xclip) every 3 s. A
# live test (TRANSITUS_VNC_CLIPBOARD in ci/vnc-interop.yml) expects exactly that text.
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
    VNC_PASSWORD=hunter2 \
    VNC_SECURITY_TYPES=VncAuth

# tigervnc-standalone-server: Xvnc; tigervnc-tools: vncpasswd (obscures the password into the
# rfbauth file; it is not in tigervnc-common); xclip: sets the X selection. vncconfig comes with
# tigervnc-common, a dependency of the server.
RUN apt-get update \
    && apt-get install -y --no-install-recommends \
        'tigervnc-standalone-server=1.12.*' 'tigervnc-tools=1.12.*' xclip \
    && rm -rf /var/lib/apt/lists/* \
    && mkdir -p /etc/vnc /tmp/.X11-unix \
    && chmod 1777 /tmp/.X11-unix \
    && printf '%s\n' "$VNC_PASSWORD" | vncpasswd -f > /etc/vnc/passwd \
    && chmod 0600 /etc/vnc/passwd

COPY <<'ENTRYPOINT' /usr/local/bin/start-tigervnc.sh
#!/bin/sh
set -eu
Xvnc :0 -geometry "$VNC_GEOMETRY" -depth 24 -rfbport 5900 \
    -SecurityTypes "$VNC_SECURITY_TYPES" -rfbauth /etc/vnc/passwd \
    -AcceptCutText -SendCutText -AlwaysShared -ac \
    -BlacklistThreshold=1000000 &
xvnc=$!
trap 'kill "$xvnc"' TERM INT
for _ in $(seq 1 100); do
    [ -S /tmp/.X11-unix/X0 ] && break
    sleep 0.1
done
export DISPLAY=:0
vncconfig -nowin &
while kill -0 "$xvnc" 2>/dev/null; do
    printf 'transitus-server-clipboard' | xclip -selection clipboard -i || true
    sleep 3
done &
wait "$xvnc"
ENTRYPOINT
RUN chmod 0755 /usr/local/bin/start-tigervnc.sh

# Healthy once the server answers with an RFB banner (honoured by `docker run`; GitLab services
# ignore it, so the CI jobs wait for the banner themselves).
HEALTHCHECK --interval=2s --timeout=3s --start-period=5s --retries=30 \
    CMD bash -c 'exec 3<>/dev/tcp/127.0.0.1/5900; head -c 4 <&3 | grep -q RFB'

EXPOSE 5900
ENTRYPOINT ["/usr/local/bin/start-tigervnc.sh"]
