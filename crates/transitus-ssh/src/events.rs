//! SSH-specific UI/status events. `transitus_proto::transport::TransportEvent` is a closed
//! enum shared by every protocol, so SSH detail (banner, negotiated algorithms, which auth
//! method won, security warnings) travels on this separate stream instead - see
//! [`SshClient::subscribe`](crate::client::SshClient::subscribe) and
//! [`SshTransport::subscribe_ssh_events`](crate::transport::SshTransport::subscribe_ssh_events).

use tokio::sync::broadcast;
use transitus_proto::restriction::Restriction;

use crate::auth::AuthMethodKind;
use crate::handler::SessionEnd;

pub(crate) const EVENTS_CAPACITY: usize = 64;

/// Algorithms negotiated by the last key exchange, for the status bar.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct NegotiatedAlgorithms {
    pub kex: String,
    pub host_key: String,
    /// Client-to-server cipher.
    pub client_cipher: String,
    /// Server-to-client cipher; SSH negotiates each direction on its own.
    pub server_cipher: String,
    pub client_mac: String,
    pub server_mac: String,
    /// Whether strict KEX (Terrapin mitigation) was negotiated; host key verification decides how to warn.
    pub strict_kex: bool,
    /// SHA-256 fingerprint of the host key the connection verified, as the trust prompt shows it.
    pub host_key_fingerprint: Option<String>,
}

/// Security-relevant conditions the UI must surface.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum SshWarning {
    /// The caller explicitly enabled agent forwarding for this session; the remote host (and
    /// anyone with root there) can use the local agent's keys while the session is open.
    AgentForwardingEnabled,
    /// The server tried to open an agent channel although forwarding was not enabled; the
    /// channel was rejected. `off_by` is the setting that turned forwarding off, when known.
    AgentForwardingChannelRejected { off_by: Option<Restriction> },
    /// The server tried to open a channel type this session did not ask for (forwarded
    /// TCP/IP, X11, ...); it was rejected. Carries the SSH channel type name.
    UnexpectedChannelRejected(String),
    /// The server did not offer strict key exchange (`kex-strict-s-v00@openssh.com`), so the
    /// session is exposed to the Terrapin prefix-truncation attack (CVE-2023-48795). Sent
    /// once, on the initial key exchange; the condition lasts for the whole session, so the
    /// UI keeps the indicator until the session ends (also readable afterwards as
    /// `NegotiatedAlgorithms::strict_kex == false`).
    StrictKexNotNegotiated,

    /// A port forward was created that is reachable beyond this machine (a non-loopback local
    /// or dynamic bind, or a remote bind on a non-loopback server address). Carries the bind
    /// address; anyone who can reach it can use the forward.
    NonLoopbackForwardBind(String),
    /// X11 forwarding was requested for a session but cannot work (no local X server,
    /// unreachable server, untrusted mode unsupported, ...); the session runs without it. The
    /// text is the reason, safe to show.
    X11ForwardingUnavailable(String),
    /// Trusted X11 forwarding was requested: the remote host gets full access to the local X
    /// server for the life of the connection.
    X11TrustedForwardingEnabled,
    /// Trusted X11 forwarding was requested but the user did not allow it (or did not answer
    /// in time); the session runs without X11.
    X11TrustedNotAllowed,
    /// The server refused the `x11-req` (for example `X11Forwarding no` in `sshd_config`).
    X11ForwardingRefused,
    /// A forwarded X11 connection was closed without relaying (wrong cookie, malformed setup,
    /// local server gone). The text is the reason, safe to show.
    X11ChannelRejected(String),
    /// The user accepted a first-seen host key to be stored, but saving it failed; this
    /// connection proceeds and the next one asks again. The text is the reason, safe to show.
    HostKeyNotStored(String),
    /// The host key was accepted while a known_hosts source could not be read completely, so a
    /// `@revoked` line in it would have been missed. The text is the reason, safe to show.
    KnownHostsUnreadable(String),
    /// The host key was accepted while a `@revoked` line that may name this host could not be
    /// read, so the key it revokes is not refused. The text is `path:line`, safe to show.
    RevocationUnreadable(String),
}

/// SSH session events delivered to subscribers.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum SshEvent {
    /// Server authentication banner (`SSH_MSG_USERAUTH_BANNER`), verbatim - the UI must render
    /// it as plain text, never through the terminal emulator.
    Banner(String),
    /// Key exchange finished with these algorithms.
    Negotiated(NegotiatedAlgorithms),
    /// Signing in to `host`:`port` starts; it may take `limit`, waits on the user left out.
    SigningIn {
        host: String,
        port: u16,
        limit: std::time::Duration,
    },
    /// The negotiator is about to try `method` (`label` is the method's display label).
    AuthAttempt {
        method: AuthMethodKind,
        label: String,
    },
    /// Authentication succeeded with `method`; the status bar shows `label`.
    AuthSucceeded {
        method: AuthMethodKind,
        label: String,
    },
    /// A security warning for the UI.
    Warning(SshWarning),
    /// The remote command/shell exited with this status.
    ExitStatus(u32),
    /// The SSH session ended, and how.
    SessionEnded { end: SessionEnd },
}

pub(crate) fn channel() -> broadcast::Sender<SshEvent> {
    broadcast::channel(EVENTS_CAPACITY).0
}
