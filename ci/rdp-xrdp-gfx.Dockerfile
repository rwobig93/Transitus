# syntax=docker/dockerfile:1.7
#
# RDP test server with the graphics pipeline (MS-RDPEGFX) for the transitus-rdp interop jobs
# (ci/rdp-tests.yml): crates/transitus-rdp/tests/rdp_graphics_e2e.rs.
#
# CI-INTERNAL ONLY: never run this image outside a pipeline network (or a local loopback-bound
# test run) and never publish it publicly. The account below is a TEST-ONLY value baked into the
# image on purpose; it protects nothing and must never be reused anywhere else.
#
#   3389  xrdp 0.10 with its X server backend: TLS security only (xrdp has no NLA/CredSSP), a
#         throwaway self-signed certificate generated at build time, account tester/hunter2
#
# xrdp gained the graphics pipeline in 0.10.0 and H.264 in 0.10.2; Ubuntu 24.04's 0.9.24 (the
# classic-codec server in ci/rdp-xrdp.Dockerfile) has neither. Debian trixie-backports carries
# 0.10.6.1, built with H.264 encoders (x264 by default), so this one server covers RemoteFX Progressive
# (a client without H.264) and H.264 (a client with it). Its gfx.toml keeps the default codec
# order, H.264 first.
#
# Base: Debian trixie from Microsoft's mirror of the Docker library images on MCR, not Docker
# Hub (same non-Docker-Hub policy as ci/rdp-xrdp.Dockerfile), pinned by index digest. apt
# packages float with the Debian archive; the pushed image itself is what CI pins by digest (see
# ci/rdp-tests.yml).
ARG BASE_IMAGE=mcr.microsoft.com/mirror/docker/library/debian:trixie@sha256:9c6e381421d0f48d1b8133e573f33c185ee16cbf505eda9c4a8a4791b25ea8a6

FROM ${BASE_IMAGE}

ENV DEBIAN_FRONTEND=noninteractive \
    RDP_USER=tester \
    RDP_PASSWORD=hunter2

# xrdp + xorgxrdp from trixie-backports: the server under test; x11-xserver-utils: xsetroot
# (paints the root window so the desktop is not uniformly black); openssl: the certificate.
RUN echo 'deb http://deb.debian.org/debian trixie-backports main' \
        > /etc/apt/sources.list.d/trixie-backports.list \
    && apt-get update \
    && apt-get install -y --no-install-recommends -t trixie-backports xrdp xorgxrdp \
    && apt-get install -y --no-install-recommends \
        xserver-xorg-core dbus-x11 x11-xserver-utils openssl \
    && rm -rf /var/lib/apt/lists/*

# The xrdp session: the same colour as ci/rdp-xrdp.Dockerfile, so the tests share the check.
COPY <<'XSESSION' /usr/local/share/rdp-test/xsession
#!/bin/sh
xsetroot -solid "#336699"
exec sleep infinity
XSESSION

# Debian links /etc/xrdp/{cert,key}.pem to the snakeoil pair under /etc/ssl/private, which the
# unprivileged xrdp process cannot reach, so the links give way to a certificate of its own.
RUN useradd -m -s /bin/bash "$RDP_USER" \
    && echo "$RDP_USER:$RDP_PASSWORD" | chpasswd \
    && install -m 0755 -o "$RDP_USER" -g "$RDP_USER" /usr/local/share/rdp-test/xsession \
        "/home/$RDP_USER/.xsession" \
    && printf 'allowed_users=anybody\nneeds_root_rights=no\n' > /etc/X11/Xwrapper.config \
    && rm -f /etc/xrdp/cert.pem /etc/xrdp/key.pem \
    && openssl req -x509 -newkey rsa:2048 -nodes -days 3650 -subj "/CN=xrdp-gfx-test" \
        -keyout /etc/xrdp/key.pem -out /etc/xrdp/cert.pem \
    && chmod 0640 /etc/xrdp/key.pem && chown root:xrdp /etc/xrdp/key.pem \
    && sed -i -e 's/^security_layer=.*/security_layer=tls/' \
        -e 's/^crypt_level=.*/crypt_level=high/' \
        -e 's|^certificate=.*|certificate=/etc/xrdp/cert.pem|' \
        -e 's|^key_file=.*|key_file=/etc/xrdp/key.pem|' /etc/xrdp/xrdp.ini

COPY <<'ENTRYPOINT' /usr/local/bin/start-rdp.sh
#!/bin/sh
set -eu
mkdir -p /run/xrdp /var/run/xrdp
chown xrdp:xrdp /run/xrdp 2>/dev/null || true
xrdp-sesman
exec xrdp --nodaemon
ENTRYPOINT
RUN chmod 0755 /usr/local/bin/start-rdp.sh

EXPOSE 3389
ENTRYPOINT ["/usr/local/bin/start-rdp.sh"]
