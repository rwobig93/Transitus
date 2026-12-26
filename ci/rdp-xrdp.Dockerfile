# syntax=docker/dockerfile:1.7
#
# RDP test servers for the transitus-rdp interop jobs (ci/rdp-tests.yml).
#
# CI-INTERNAL ONLY: never run this image outside a pipeline network (or a local loopback-bound
# test run) and never publish it publicly. The account below is a TEST-ONLY value baked into the
# image on purpose; it protects nothing and must never be reused anywhere else.
#
#   3389  xrdp with its X server backend: TLS security only (xrdp has no NLA/CredSSP), a
#         throwaway self-signed certificate generated at build time, account tester/hunter2
#   3390  FreeRDP shadow server on a virtual X display: NLA (CredSSP/NTLM) against a SAM file
#         holding tester/hunter2, a self-signed certificate it generates at start
#
# Base: Ubuntu 24.04 from Microsoft's mirror of the Docker library images on MCR, not Docker
# Hub (same non-Docker-Hub policy as ci/linux/Dockerfile and ci/vnc-*.Dockerfile), pinned by
# index digest. apt packages float with the Ubuntu archive; the pushed image itself is what CI
# pins by digest (see ci/rdp-tests.yml).
ARG BASE_IMAGE=mcr.microsoft.com/mirror/docker/library/ubuntu:24.04@sha256:c35e29c9450151419d9448b0fd75374fec4fff364a27f176fb458d472dfc9e54

# Smart card: xrdp serves a redirected smart card reader on a socket of its own protocol, which only
# xrdp's own client library speaks (sesman/chansrv/pcsc/xrdp_pcsc.c, Apache-2.0, not packaged
# by Ubuntu; the system libpcsclite refuses the socket). It is built here from the source of
# the xrdp release Ubuntu ships, pinned by hash, with a stand-in for the one xrdp helper it uses.
FROM ${BASE_IMAGE} AS xrdp-pcsc
ARG XRDP_PCSC_URL=https://raw.githubusercontent.com/neutrinolabs/xrdp/v0.9.24/sesman/chansrv/pcsc/xrdp_pcsc.c
ARG XRDP_PCSC_SHA256=b643f053dc20ab42e0425a066e936d7057add3d4143e70e53635c453289d5bd0
RUN apt-get update \
    && apt-get install -y --no-install-recommends gcc libc6-dev curl ca-certificates \
    && rm -rf /var/lib/apt/lists/*
COPY <<'HEADER' /build/string_calls.h
#include <stdlib.h>
/* ":10.0" -> 10, as xrdp's common/string_calls.c does; -1 when there is no display number. */
static int g_get_display_num_from_display(const char *display)
{
    const char *colon = display == NULL ? NULL : strrchr(display, ':');
    return colon == NULL || colon[1] < '0' || colon[1] > '9' ? -1 : atoi(colon + 1);
}
HEADER
RUN cd /build \
    && curl -fsSL "${XRDP_PCSC_URL}" -o xrdp_pcsc.c \
    && echo "${XRDP_PCSC_SHA256}  xrdp_pcsc.c" | sha256sum -c - \
    && gcc -shared -fPIC -O2 -include string.h -I. -o libpcsclite.so.1 xrdp_pcsc.c -lpthread

FROM ${BASE_IMAGE}

ENV DEBIAN_FRONTEND=noninteractive \
    RDP_USER=tester \
    RDP_PASSWORD=hunter2

# xrdp + xorgxrdp: the server under test on 3389; xvfb + freerdp2-shadow-x11 + winpr-utils: the
# NLA server on 3390 and the tool that writes its SAM file; x11-xserver-utils: xsetroot (paints
# the root windows so the desktops are not uniformly black); openssl: the certificates; xclip +
# fuse3: the clipboard and shared-drive probes of the channel tests (.xsession below);
# pcsc-tools: the smart card probe.
RUN apt-get update \
    && apt-get install -y --no-install-recommends \
        xrdp xorgxrdp xserver-xorg-core dbus-x11 x11-xserver-utils \
        xvfb freerdp2-shadow-x11 winpr-utils openssl xclip fuse3 pcsc-tools \
    && rm -rf /var/lib/apt/lists/*

# The xrdp session: paints the desktop, then probes the channels for
# crates/transitus-rdp/tests/rdp_channels_e2e.rs. Clipboard: text the client offers as
# `to-server:X` is read (a paste on the server) and copied back as `echo:X`. Drive (xrdp mounts
# redirected drives with FUSE under ~/thinclient_drives, only when the container has /dev/fuse):
# in a drive holding `probe-request`, it lists the drive, reads `inside.txt`, tries the
# `escape` link and writes all that to `probe-result` through a temporary file and a rename.
COPY <<'XSESSION' /usr/local/share/rdp-test/xsession
#!/bin/sh
xsetroot -solid "#336699"
while sleep 1; do
    clip=$(xclip -o -selection clipboard 2>/dev/null) || clip=
    case "$clip" in
        to-server:*) printf 'echo:%s' "${clip#to-server:}" | xclip -selection clipboard ;;
    esac
    for drive in "$HOME"/thinclient_drives/*/; do
        [ -f "${drive}probe-request" ] && [ ! -f "${drive}probe-result" ] || continue
        {
            echo "listing:"; ls -A "$drive"
            echo "inside:"; cat "${drive}inside.txt"; echo
            echo "escape:"; cat "${drive}escape/secret.txt" 2>/dev/null || echo "refused"
        } > "${drive}probe-result.tmp" && mv "${drive}probe-result.tmp" "${drive}probe-result"
    done
    # Smart card: once xrdp serves a redirected reader (~/.pcsc<display>/pcscd.comm),
    # list the readers and send a VERIFY with the virtual test card's PIN (1234) through xrdp's
    # client library, then copy the result to the clipboard as `scard:...`.
    for socket in "$HOME"/.pcsc*/pcscd.comm; do
        [ -S "$socket" ] && [ ! -f "$HOME/.scard-probed" ] || continue
        touch "$HOME/.scard-probed"
        result=$(
            export LD_LIBRARY_PATH=/opt/xrdp-pcsc XRDP_SESSION="${XRDP_SESSION:-1}"
            echo "readers:"; timeout 20 pcsc_scan -r 2>&1
            echo "verify:"; printf '00 20 00 00 04 31 32 33 34\n' | timeout 20 scriptor 2>&1
        )
        printf 'scard:%s' "$result" | xclip -selection clipboard
    done
done
XSESSION
COPY --from=xrdp-pcsc /build/libpcsclite.so.1 /opt/xrdp-pcsc/libpcsclite.so.1

RUN useradd -m -s /bin/bash "$RDP_USER" \
    && echo "$RDP_USER:$RDP_PASSWORD" | chpasswd \
    && install -m 0755 -o "$RDP_USER" -g "$RDP_USER" /usr/local/share/rdp-test/xsession \
        "/home/$RDP_USER/.xsession" \
    && printf 'allowed_users=anybody\nneeds_root_rights=no\n' > /etc/X11/Xwrapper.config \
    && openssl req -x509 -newkey rsa:2048 -nodes -days 3650 -subj "/CN=xrdp-test" \
        -keyout /etc/xrdp/key.pem -out /etc/xrdp/cert.pem \
    && chmod 0640 /etc/xrdp/key.pem && chown root:xrdp /etc/xrdp/key.pem \
    && sed -i -e 's/^security_layer=.*/security_layer=tls/' \
        -e 's/^crypt_level=.*/crypt_level=high/' \
        -e 's|^certificate=.*|certificate=/etc/xrdp/cert.pem|' \
        -e 's|^key_file=.*|key_file=/etc/xrdp/key.pem|' /etc/xrdp/xrdp.ini \
    && mkdir -p /etc/freerdp-shadow \
    && winpr-hash -u "$RDP_USER" -p "$RDP_PASSWORD" -f sam > /etc/freerdp-shadow/sam

COPY <<'ENTRYPOINT' /usr/local/bin/start-rdp.sh
#!/bin/sh
set -eu
# NLA server: FreeRDP shadow on its own virtual display. -noreset: Xvfb otherwise resets when its
# last client disconnects (xsetroot, or the shadow server's first probe connection), and a client
# connecting during the reset is dropped, so the shadow server failed to open the display.
Xvfb :5 -screen 0 1024x768x24 -ac -nolisten tcp -noreset &
i=0
until [ -S /tmp/.X11-unix/X5 ]; do
    i=$((i + 1))
    [ "$i" -le 100 ] || { echo "Xvfb did not start" >&2; exit 1; }
    sleep 0.1
done
DISPLAY=:5 xsetroot -solid '#663399'
# It generates its own self-signed certificate on first start. As root it cannot open the
# display (FreeRDP 2.11), so it runs as the test user. Started again whenever it exits: port 3390
# would stay closed otherwise.
while :; do
    runuser -u "$RDP_USER" -- env DISPLAY=:5 HOME="/home/$RDP_USER" freerdp-shadow-cli \
        /port:3390 /sec:nla +auth /sam-file:/etc/freerdp-shadow/sam >> /tmp/shadow.log 2>&1 || true
    echo "freerdp-shadow-cli exited, starting it again" >&2
    sleep 1
done &
# TLS server: xrdp and its session manager.
mkdir -p /run/xrdp /var/run/xrdp
chown xrdp:xrdp /run/xrdp 2>/dev/null || true
xrdp-sesman
exec xrdp --nodaemon
ENTRYPOINT
RUN chmod 0755 /usr/local/bin/start-rdp.sh

EXPOSE 3389 3390
ENTRYPOINT ["/usr/local/bin/start-rdp.sh"]
