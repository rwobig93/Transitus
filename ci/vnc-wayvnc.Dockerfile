# syntax=docker/dockerfile:1.7
#
# wayvnc test server for the transitus-rfb interop jobs (7-10, ci/vnc-interop.yml).
#
# CI-INTERNAL ONLY: never run this image outside a pipeline network and never publish it
# publicly. The user name, password and TLS key below are TEST-ONLY values generated or baked
# in on purpose; they protect nothing and must never be reused anywhere else.
#
# A headless sway (wlroots) compositor with two virtual outputs, so wayvnc is exercised as the
# multi-head reference server, and three wayvnc servers attached to it:
#   5900  HEADLESS-1, no authentication (security type None)
#   5901  HEADLESS-1, VeNCrypt (TLS, throwaway self-signed certificate) with the Plain
#         sub-type: user "tester", password "hunter2"
#   5902  HEADLESS-2 (the second head), no authentication
# wayvnc has no classic VNC authentication (DES); the classic-auth interop case is covered by
# the x11vnc server (ci/vnc-x11vnc.Dockerfile). wayvnc 0.7.2 (Ubuntu 24.04) is what the
# archive ships; verify the auth options against `wayvnc --help` when the base is re-pinned.
#
# Base: Ubuntu 24.04 from Microsoft's mirror of the Docker library images on MCR, not Docker
# Hub (same non-Docker-Hub policy as ci/linux/Dockerfile), pinned by index digest. Re-pin with
#   docker buildx imagetools inspect mcr.microsoft.com/mirror/docker/library/ubuntu:24.04
# apt packages float with the Ubuntu archive; the pushed image itself is what CI pins by
# digest (see ci/vnc-interop.yml).
ARG BASE_IMAGE=mcr.microsoft.com/mirror/docker/library/ubuntu:24.04@sha256:c35e29c9450151419d9448b0fd75374fec4fff364a27f176fb458d472dfc9e54
FROM ${BASE_IMAGE}

ENV DEBIAN_FRONTEND=noninteractive \
    XDG_RUNTIME_DIR=/tmp/xdg \
    WAYLAND_DISPLAY=wayland-1 \
    WLR_BACKENDS=headless \
    WLR_LIBINPUT_NO_DEVICES=1 \
    WLR_RENDERER=pixman \
    WLR_NO_HARDWARE_CURSORS=1

# sway: minimal wlroots compositor with a headless backend (no GPU or seat needed); wayvnc:
# the server under test; openssl: throwaway TLS certificate for the VeNCrypt server.
RUN apt-get update \
    && apt-get install -y --no-install-recommends sway wayvnc openssl \
    && rm -rf /var/lib/apt/lists/* \
    && mkdir -p /etc/wayvnc \
    && openssl req -x509 -newkey rsa:2048 -nodes -days 3650 -subj "/CN=transitus-vnc-test" \
        -keyout /etc/wayvnc/tls_key.pem -out /etc/wayvnc/tls_cert.pem

COPY <<'CONFIG' /etc/wayvnc/none.conf
address=0.0.0.0
enable_auth=false
CONFIG

COPY <<'CONFIG' /etc/wayvnc/tls.conf
address=0.0.0.0
enable_auth=true
username=tester
password=hunter2
private_key_file=/etc/wayvnc/tls_key.pem
certificate_file=/etc/wayvnc/tls_cert.pem
CONFIG

COPY <<'CONFIG' /etc/sway-headless.conf
output HEADLESS-1 resolution 1024x768 position 0 0
output * bg #336699 solid_color
CONFIG

COPY <<'ENTRYPOINT' /usr/local/bin/start-wayvnc.sh
#!/bin/sh
set -eu
# wayvnc 0.7.2 leaves SIGPIPE at its default (terminate; ignored only from wayvnc 0.9, upstream
# commit a7fe8cc) and neatvnc writes TLS records without MSG_NOSIGNAL, so a VeNCrypt client that
# closes while the server still sends killed the 5901 server for every later case. An ignored
# signal stays ignored across exec, so every process started below inherits this.
trap "" PIPE
mkdir -p "$XDG_RUNTIME_DIR"
chmod 0700 "$XDG_RUNTIME_DIR"
sway -c /etc/sway-headless.conf &
i=0
until [ -S "$XDG_RUNTIME_DIR/$WAYLAND_DISPLAY" ]; do
    i=$((i + 1))
    [ "$i" -le 100 ] || { echo "sway did not start" >&2; exit 1; }
    sleep 0.1
done
export SWAYSOCK
SWAYSOCK="$(ls "$XDG_RUNTIME_DIR"/sway-ipc.*.sock | head -n 1)"
# Second head: sway names headless outputs HEADLESS-1, HEADLESS-2, ...
swaymsg create_output
swaymsg output HEADLESS-2 resolution 800x600 position 1024 0
# Each wayvnc needs its own control socket (-S) to run alongside the others.
wayvnc -S /tmp/wayvncctl-5900 -C /etc/wayvnc/none.conf -o HEADLESS-1 0.0.0.0 5900 &
wayvnc -S /tmp/wayvncctl-5901 -C /etc/wayvnc/tls.conf -o HEADLESS-1 0.0.0.0 5901 &
exec wayvnc -S /tmp/wayvncctl-5902 -C /etc/wayvnc/none.conf -o HEADLESS-2 0.0.0.0 5902
ENTRYPOINT
RUN chmod 0755 /usr/local/bin/start-wayvnc.sh

EXPOSE 5900 5901 5902
ENTRYPOINT ["/usr/local/bin/start-wayvnc.sh"]
