# syntax=docker/dockerfile:1.7
#
# x11vnc test server for the transitus-rfb interop jobs (7-10, ci/vnc-interop.yml).
#
# CI-INTERNAL ONLY: never run this image outside a pipeline network and never publish it
# publicly. The password below is a TEST-ONLY value baked into the image on purpose; it
# protects nothing and must never be reused anywhere else.
#
# One virtual X display (Xvfb :0) with two x11vnc servers attached to it:
#   5900  classic VNC authentication (security type 2, DES challenge), password "hunter2"
#   5901  VeNCrypt over TLS with a throwaway self-signed certificate (x11vnc `-ssl TMP`;
#         VeNCrypt X509 sub-types plus anonymous DH), password "hunter2" where the sub-type
#         asks for one
# x11vnc 0.9.16 (Ubuntu 24.04) implements VeNCrypt: `-ssl` enables it and `-vencrypt` only
# tunes it (`x11vnc -help`, "-vencrypt mode").
#
# Base: Ubuntu 24.04 from Microsoft's mirror of the Docker library images on MCR, not Docker
# Hub (same non-Docker-Hub policy as ci/linux/Dockerfile), pinned by index digest. Re-pin with
#   docker buildx imagetools inspect mcr.microsoft.com/mirror/docker/library/ubuntu:24.04
# apt packages float with the Ubuntu archive; the pushed image itself is what CI pins by
# digest (see ci/vnc-interop.yml).
ARG BASE_IMAGE=mcr.microsoft.com/mirror/docker/library/ubuntu:24.04@sha256:c35e29c9450151419d9448b0fd75374fec4fff364a27f176fb458d472dfc9e54
FROM ${BASE_IMAGE}

ENV DEBIAN_FRONTEND=noninteractive \
    DISPLAY=:0 \
    VNC_GEOMETRY=1024x768x24 \
    VNC_PASSWORD=hunter2

# xvfb: virtual X server; x11vnc: the server under test; x11-xserver-utils: xsetroot (paints
# the root window so the framebuffer is not uniformly black); openssl: `-ssl TMP` shells out
# to it.
RUN apt-get update \
    && apt-get install -y --no-install-recommends \
        xvfb x11vnc x11-xserver-utils openssl \
    && rm -rf /var/lib/apt/lists/*

COPY <<'ENTRYPOINT' /usr/local/bin/start-x11vnc.sh
#!/bin/sh
set -eu
Xvfb "$DISPLAY" -screen 0 "$VNC_GEOMETRY" -ac -nolisten tcp &
i=0
until [ -S "/tmp/.X11-unix/X${DISPLAY#:}" ]; do
    i=$((i + 1))
    [ "$i" -le 100 ] || { echo "Xvfb did not start" >&2; exit 1; }
    sleep 0.1
done
xsetroot -display "$DISPLAY" -solid '#336699'
# Classic VNC auth. `-passwd` takes the password on the command line: acceptable here only
# because it is the fixed test password.
x11vnc -display "$DISPLAY" -rfbport 5900 -passwd "$VNC_PASSWORD" -forever -shared -noxdamage -bg -o /tmp/x11vnc-5900.log
# VeNCrypt (TLS). `-ssl TMP` generates a throwaway self-signed certificate at start.
exec x11vnc -display "$DISPLAY" -rfbport 5901 -passwd "$VNC_PASSWORD" -ssl TMP -vencrypt support -forever -shared -noxdamage
ENTRYPOINT
RUN chmod 0755 /usr/local/bin/start-x11vnc.sh

EXPOSE 5900 5901
ENTRYPOINT ["/usr/local/bin/start-x11vnc.sh"]
