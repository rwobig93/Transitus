//! The russh client [`Handler`](russh::client::Handler): host key hook, banner/KEX events,
//! and the policy for server-initiated channels. russh's defaults accept every
//! server-initiated channel (agent, forwarded TCP/IP, X11, even session channels); this
//! handler rejects all of them unless the session explicitly opted in - agent channels via
//! [`SshConnectConfig::agent_forwarding`](crate::client::SshConnectConfig), forwarded TCP/IP,
//! streamlocal and X11 channels via an [`InboundChannels`] handler (port forwarding/X11 forwarding plug in there).

use std::sync::{Arc, Mutex};

use russh::client::{DisconnectReason, Msg, Session};
use russh::keys::PublicKeyOrCertificate;
use russh::{Channel, ChannelOpenFailure};
use tokio::sync::{broadcast, watch};
use transitus_core::sync::MutexExt;

use crate::agent::{SshAgentClient, relay_agent_channel};
use crate::error::Refusal;
use crate::events::{NegotiatedAlgorithms, SshEvent, SshWarning};
use crate::hostkey::HostKeyFingerprint;
use crate::resources::{Resource, ResourceGuard, ResourceProbe};
use crate::verifier::{HostKeyContext, HostKeyDecision, HostKeyVerifier, KexVerdict};
use transitus_proto::restriction::Restriction;

/// A server-initiated channel a session may choose to accept.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum InboundChannelKind {
    /// Remote port forwarding (`forwarded-tcpip`).
    ForwardedTcpip {
        connected_address: String,
        connected_port: u32,
        originator_address: String,
        originator_port: u32,
    },
    /// Remote Unix socket forwarding (`forwarded-streamlocal@openssh.com`).
    ForwardedStreamlocal { socket_path: String },
    /// X11 forwarding (`x11`).
    X11 {
        originator_address: String,
        originator_port: u32,
    },
}

/// Opt-in acceptance of server-initiated channels. Without one, every such channel is
/// rejected.
pub trait InboundChannels: Send + Sync {
    /// Whether to accept a channel of `kind`. Called before the channel is confirmed.
    fn should_accept(&self, kind: &InboundChannelKind) -> bool;

    /// Receives an accepted, confirmed channel. Must not block; spawn work instead.
    fn accepted(&self, kind: InboundChannelKind, channel: Channel<Msg>);
}

/// Why a connection failed, as far as the error says.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum EndCause {
    /// The peer closed the stream without a disconnect message (end of stream, hang-up).
    PeerClosed,
    /// The link was reset or aborted (connection reset, aborted, broken pipe).
    Reset,
    TimedOut,
    Other,
}

impl EndCause {
    /// The cause behind a russh error.
    pub fn of(err: &russh::Error) -> Self {
        use std::io::ErrorKind;
        match err {
            russh::Error::HUP | russh::Error::Disconnect => EndCause::PeerClosed,
            russh::Error::ConnectionTimeout
            | russh::Error::KeepaliveTimeout
            | russh::Error::InactivityTimeout => EndCause::TimedOut,
            russh::Error::IO(io) => match io.kind() {
                ErrorKind::UnexpectedEof => EndCause::PeerClosed,
                ErrorKind::ConnectionReset
                | ErrorKind::ConnectionAborted
                | ErrorKind::BrokenPipe => EndCause::Reset,
                ErrorKind::TimedOut => EndCause::TimedOut,
                _ => EndCause::Other,
            },
            _ => EndCause::Other,
        }
    }

    /// Whether the other side or the link ended the connection, as opposed to a fault in what
    /// was exchanged.
    pub fn hung_up(self) -> bool {
        matches!(self, EndCause::PeerClosed | EndCause::Reset)
    }
}

/// How a russh session task ended.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum SessionEnd {
    /// The server sent `SSH_MSG_DISCONNECT`, or the session was closed after a local
    /// disconnect request. `reason_code` is the server's reason code when it sent one.
    Disconnected {
        reason_code: Option<u32>,
        description: String,
    },
    /// The connection failed (I/O error, protocol error, EOF without disconnect). `error` is
    /// the raw error text.
    Failed { cause: EndCause, error: String },
}

impl SessionEnd {
    pub fn describe(&self) -> String {
        match self {
            SessionEnd::Disconnected { description, .. } if description.is_empty() => {
                "disconnected".into()
            }
            SessionEnd::Disconnected { description, .. } => {
                format!("disconnected: {description}")
            }
            SessionEnd::Failed { error, .. } => format!("connection lost: {error}"),
        }
    }
}

/// How long a failed call waits for the session task to record the server's disconnect message.
const DISCONNECT_GRACE: std::time::Duration = std::time::Duration::from_millis(250);

/// Most of a server banner kept for the sign-in failure text.
const MAX_BANNER_BYTES: usize = 4096;

type EndListener = Box<dyn Fn(&SessionEnd) + Send + Sync>;

/// State shared between a [`ClientHandler`] (owned by the russh session task) and the
/// [`SshClient`](crate::client::SshClient)/transport that observes it.
pub(crate) struct SessionShared {
    pub events: broadcast::Sender<SshEvent>,
    pub probe: ResourceProbe,
    pub host_key_rejection: Mutex<Option<Refusal>>,
    /// Why [`HostKeyVerifier::review_kex`] refused the initial key exchange.
    pub kex_refusal: Mutex<Option<Refusal>>,
    pub negotiated: Mutex<Option<NegotiatedAlgorithms>>,
    /// Fingerprint of the last accepted host key; a rekey reuses it.
    pub host_key_fingerprint: Mutex<Option<String>>,
    pub agent_forwarding: Option<Arc<dyn SshAgentClient>>,
    /// Why agent forwarding is off, for the warning about an agent channel the server opens.
    pub agent_forwarding_off_by: Option<Restriction>,
    pub inbound: Option<Arc<dyn InboundChannels>>,
    /// The last pre-authentication banner, cut to [`MAX_BANNER_BYTES`].
    last_banner: Mutex<Option<String>>,
    end_reason: Mutex<Option<SessionEnd>>,
    ended: watch::Sender<Option<SessionEnd>>,
    listeners: Mutex<Vec<EndListener>>,
    /// `true` while the host key verifier runs (pauses the connect timeout).
    verifying: watch::Sender<bool>,
}

impl SessionShared {
    pub fn new(
        events: broadcast::Sender<SshEvent>,
        probe: ResourceProbe,
        agent_forwarding: Option<Arc<dyn SshAgentClient>>,
        inbound: Option<Arc<dyn InboundChannels>>,
    ) -> Self {
        Self {
            events,
            probe,
            host_key_rejection: Mutex::new(None),
            kex_refusal: Mutex::new(None),
            negotiated: Mutex::new(None),
            host_key_fingerprint: Mutex::new(None),
            agent_forwarding,
            agent_forwarding_off_by: None,
            inbound,
            last_banner: Mutex::new(None),
            end_reason: Mutex::new(None),
            ended: watch::channel(None).0,
            listeners: Mutex::new(Vec::new()),
            verifying: watch::channel(false).0,
        }
    }

    pub fn record_banner(&self, banner: &str) {
        let mut end = banner.len().min(MAX_BANNER_BYTES);
        while !banner.is_char_boundary(end) {
            end -= 1;
        }
        *self.last_banner.lock_recover() = Some(banner[..end].to_owned());
    }

    pub fn last_banner(&self) -> Option<String> {
        self.last_banner.lock_recover().clone()
    }

    pub fn subscribe_verifying(&self) -> watch::Receiver<bool> {
        self.verifying.subscribe()
    }

    pub fn subscribe_end(&self) -> watch::Receiver<Option<SessionEnd>> {
        self.ended.subscribe()
    }

    /// Registers `listener` to run once when the session task ends; runs it immediately if
    /// the session already ended.
    pub fn on_end(&self, listener: EndListener) {
        // Check-and-register under the listeners lock; `finish` publishes the end under the
        // same lock, so a listener can never be registered after `finish` drained the list.
        let mut listeners = self.listeners.lock_recover();
        let ended = self.ended.borrow().clone();
        match ended {
            Some(end) => {
                drop(listeners);
                listener(&end);
            }
            None => listeners.push(listener),
        }
    }

    /// The reason code and message of the `SSH_MSG_DISCONNECT` the server sent, if it sent one.
    pub fn peek_server_disconnect(&self) -> Option<(Option<u32>, String)> {
        let from = |end: &SessionEnd| match end {
            SessionEnd::Disconnected {
                reason_code,
                description,
            } => Some((*reason_code, description.clone())),
            SessionEnd::Failed { .. } => None,
        };
        let recorded = self.end_reason.lock_recover().as_ref().and_then(from);
        recorded.or_else(|| self.ended.borrow().as_ref().and_then(from))
    }

    /// Like [`peek_server_disconnect`](Self::peek_server_disconnect), but gives the session task
    /// a moment to record the message when a call on the connection failed before it did.
    pub async fn server_disconnect(&self) -> Option<(Option<u32>, String)> {
        if let Some(found) = self.peek_server_disconnect() {
            return Some(found);
        }
        let mut ended = self.subscribe_end();
        let _ = tokio::time::timeout(DISCONNECT_GRACE, ended.wait_for(Option::is_some)).await;
        self.peek_server_disconnect()
    }

    fn record_end_reason(&self, end: SessionEnd) {
        self.end_reason.lock_recover().get_or_insert(end);
    }

    /// Publishes the final end reason. Called from the handler's `Drop`, i.e. only once the
    /// russh session task has really finished with the connection.
    fn finish(&self) {
        let end = self
            .end_reason
            .lock_recover()
            .take()
            .unwrap_or_else(|| SessionEnd::Failed {
                cause: EndCause::Other,
                error: "session task ended".into(),
            });
        let _ = self
            .events
            .send(SshEvent::SessionEnded { end: end.clone() });
        let listeners = {
            let mut listeners = self.listeners.lock_recover();
            self.ended.send_replace(Some(end.clone()));
            std::mem::take(&mut *listeners)
        };
        for listener in &listeners {
            listener(&end);
        }
    }
}

struct VerifyingGuard<'a>(&'a watch::Sender<bool>);

impl<'a> VerifyingGuard<'a> {
    fn new(flag: &'a watch::Sender<bool>) -> Self {
        flag.send_replace(true);
        Self(flag)
    }
}

impl Drop for VerifyingGuard<'_> {
    fn drop(&mut self) {
        self.0.send_replace(false);
    }
}

/// russh client handler for one connection. Not constructible outside this crate; exposed
/// only as the type parameter of [`SshClient::handle`](crate::client::SshClient::handle).
pub struct ClientHandler {
    context: HostKeyContext,
    verifier: Arc<dyn HostKeyVerifier>,
    shared: Arc<SessionShared>,
    /// Set once the initial key exchange completed (later `kex_done` calls are rekeys).
    initial_kex_done: bool,
    _session: ResourceGuard,
}

impl ClientHandler {
    pub(crate) fn new(
        context: HostKeyContext,
        verifier: Arc<dyn HostKeyVerifier>,
        shared: Arc<SessionShared>,
    ) -> Self {
        let session = shared.probe.track(Resource::Session);
        Self {
            context,
            verifier,
            shared,
            initial_kex_done: false,
            _session: session,
        }
    }

    fn reject_unexpected(&self, channel_type: &str) {
        tracing::warn!(
            channel_type,
            "rejected server-initiated channel the session did not request"
        );
        let _ = self
            .shared
            .events
            .send(SshEvent::Warning(SshWarning::UnexpectedChannelRejected(
                channel_type.into(),
            )));
    }

    async fn inbound(
        &self,
        channel_type: &str,
        kind: InboundChannelKind,
        channel: Channel<Msg>,
        reply: russh::client::ChannelOpenHandle,
    ) {
        match &self.shared.inbound {
            Some(inbound) if inbound.should_accept(&kind) => {
                reply.accept().await;
                inbound.accepted(kind, channel);
            }
            _ => {
                self.reject_unexpected(channel_type);
                reply
                    .reject(ChannelOpenFailure::AdministrativelyProhibited)
                    .await;
            }
        }
    }
}

impl Drop for ClientHandler {
    fn drop(&mut self) {
        self.shared.finish();
    }
}

impl russh::client::Handler for ClientHandler {
    type Error = russh::Error;

    async fn auth_banner(
        &mut self,
        banner: &str,
        _session: &mut Session,
    ) -> Result<(), Self::Error> {
        self.shared.record_banner(banner);
        let _ = self.shared.events.send(SshEvent::Banner(banner.to_owned()));
        Ok(())
    }

    async fn check_server_key(
        &mut self,
        server_public_key: &PublicKeyOrCertificate,
    ) -> Result<bool, Self::Error> {
        let (decision, warnings) = {
            // Pauses the connect timeout; the guard resumes it even if this future is dropped.
            let _paused = VerifyingGuard::new(&self.shared.verifying);
            self.verifier
                .verify_noted(&self.context, server_public_key)
                .await
        };
        match decision {
            HostKeyDecision::Accept => {
                *self.shared.host_key_fingerprint.lock_recover() =
                    Some(HostKeyFingerprint::from_presented(server_public_key).to_string());
                for warning in warnings {
                    let _ = self.shared.events.send(SshEvent::Warning(warning));
                }
                Ok(true)
            }
            HostKeyDecision::Reject { reason, by } => {
                tracing::warn!(host = %self.context.host, port = self.context.port, %reason, "host key rejected");
                *self.shared.host_key_rejection.lock_recover() = Some(Refusal::new(reason, by));
                Ok(false)
            }
        }
    }

    async fn kex_done(
        &mut self,
        _shared_secret: Option<&[u8]>,
        names: &russh::Names,
        _session: &mut Session,
    ) -> Result<(), Self::Error> {
        let negotiated = NegotiatedAlgorithms {
            kex: names.kex.as_ref().to_owned(),
            host_key: names.key.to_string(),
            client_cipher: names.client_cipher.as_ref().to_owned(),
            server_cipher: names.server_cipher.as_ref().to_owned(),
            client_mac: names.client_mac.as_ref().to_owned(),
            server_mac: names.server_mac.as_ref().to_owned(),
            strict_kex: names.strict_kex(),
            host_key_fingerprint: self.shared.host_key_fingerprint.lock_recover().clone(),
        };
        *self.shared.negotiated.lock_recover() = Some(negotiated.clone());
        let _ = self
            .shared
            .events
            .send(SshEvent::Negotiated(negotiated.clone()));
        if std::mem::replace(&mut self.initial_kex_done, true) {
            return Ok(());
        }
        // Initial key exchange. russh calls this only after `check_server_key`
        // accepted the host key, so a policy refusal follows any TOFU prompt.
        if !negotiated.strict_kex {
            tracing::warn!(host = %self.context.host, port = self.context.port, "server does not support strict KEX (Terrapin, CVE-2023-48795)");
            let _ = self
                .shared
                .events
                .send(SshEvent::Warning(SshWarning::StrictKexNotNegotiated));
        }
        if let KexVerdict::Refuse { reason, by } =
            self.verifier.review_kex(&self.context, &negotiated)
        {
            tracing::warn!(host = %self.context.host, port = self.context.port, %reason, "key exchange refused");
            *self.shared.kex_refusal.lock_recover() = Some(Refusal::new(reason, by));
            return Err(russh::Error::Kex);
        }
        Ok(())
    }

    async fn server_channel_open_agent_forward(
        &mut self,
        channel: Channel<Msg>,
        reply: russh::client::ChannelOpenHandle,
        _session: &mut Session,
    ) -> Result<(), Self::Error> {
        let Some(agent) = self.shared.agent_forwarding.clone() else {
            tracing::warn!("server opened an agent channel but agent forwarding is disabled");
            let _ = self.shared.events.send(SshEvent::Warning(
                SshWarning::AgentForwardingChannelRejected {
                    off_by: self.shared.agent_forwarding_off_by,
                },
            ));
            reply
                .reject(ChannelOpenFailure::AdministrativelyProhibited)
                .await;
            return Ok(());
        };
        reply.accept().await;
        let guard = self.shared.probe.track(Resource::Task);
        tokio::spawn(async move {
            let _guard = guard;
            relay_agent_channel(channel, agent).await;
        });
        Ok(())
    }

    async fn server_channel_open_forwarded_tcpip(
        &mut self,
        channel: Channel<Msg>,
        connected_address: &str,
        connected_port: u32,
        originator_address: &str,
        originator_port: u32,
        reply: russh::client::ChannelOpenHandle,
        _session: &mut Session,
    ) -> Result<(), Self::Error> {
        let kind = InboundChannelKind::ForwardedTcpip {
            connected_address: connected_address.to_owned(),
            connected_port,
            originator_address: originator_address.to_owned(),
            originator_port,
        };
        self.inbound("forwarded-tcpip", kind, channel, reply).await;
        Ok(())
    }

    async fn server_channel_open_forwarded_streamlocal(
        &mut self,
        channel: Channel<Msg>,
        socket_path: &str,
        reply: russh::client::ChannelOpenHandle,
        _session: &mut Session,
    ) -> Result<(), Self::Error> {
        let kind = InboundChannelKind::ForwardedStreamlocal {
            socket_path: socket_path.to_owned(),
        };
        self.inbound("forwarded-streamlocal@openssh.com", kind, channel, reply)
            .await;
        Ok(())
    }

    async fn server_channel_open_x11(
        &mut self,
        channel: Channel<Msg>,
        originator_address: &str,
        originator_port: u32,
        reply: russh::client::ChannelOpenHandle,
        _session: &mut Session,
    ) -> Result<(), Self::Error> {
        let kind = InboundChannelKind::X11 {
            originator_address: originator_address.to_owned(),
            originator_port,
        };
        self.inbound("x11", kind, channel, reply).await;
        Ok(())
    }

    async fn server_channel_open_session(
        &mut self,
        _channel: Channel<Msg>,
        reply: russh::client::ChannelOpenHandle,
        _session: &mut Session,
    ) -> Result<(), Self::Error> {
        self.reject_unexpected("session");
        reply
            .reject(ChannelOpenFailure::AdministrativelyProhibited)
            .await;
        Ok(())
    }

    async fn server_channel_open_direct_tcpip(
        &mut self,
        _channel: Channel<Msg>,
        _host_to_connect: &str,
        _port_to_connect: u32,
        _originator_address: &str,
        _originator_port: u32,
        reply: russh::client::ChannelOpenHandle,
        _session: &mut Session,
    ) -> Result<(), Self::Error> {
        self.reject_unexpected("direct-tcpip");
        reply
            .reject(ChannelOpenFailure::AdministrativelyProhibited)
            .await;
        Ok(())
    }

    async fn server_channel_open_direct_streamlocal(
        &mut self,
        _channel: Channel<Msg>,
        _socket_path: &str,
        reply: russh::client::ChannelOpenHandle,
        _session: &mut Session,
    ) -> Result<(), Self::Error> {
        self.reject_unexpected("direct-streamlocal@openssh.com");
        reply
            .reject(ChannelOpenFailure::AdministrativelyProhibited)
            .await;
        Ok(())
    }

    async fn disconnected(
        &mut self,
        reason: DisconnectReason<Self::Error>,
    ) -> Result<(), Self::Error> {
        match reason {
            DisconnectReason::ReceivedDisconnect(info) => {
                self.shared.record_end_reason(SessionEnd::Disconnected {
                    reason_code: Some(info.reason_code as u32),
                    description: info.message,
                });
                Ok(())
            }
            DisconnectReason::Error(err) => {
                // During a re-key only russh's own comparison with the accepted key gives this error.
                let error = if self.initial_kex_done && matches!(err, russh::Error::UnknownKey) {
                    tracing::warn!(host = %self.context.host, port = self.context.port, "the server presented a different host key during a key exchange");
                    "the server presented a different host key during a key exchange".to_owned()
                } else {
                    err.to_string()
                };
                self.shared.record_end_reason(SessionEnd::Failed {
                    cause: EndCause::of(&err),
                    error,
                });
                Err(err)
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use std::sync::atomic::{AtomicUsize, Ordering};

    use super::*;

    #[test]
    fn end_listeners_run_exactly_once_whether_registered_before_or_after_the_end() {
        let shared = SessionShared::new(crate::events::channel(), ResourceProbe::new(), None, None);
        let calls = Arc::new(AtomicUsize::new(0));
        let early = calls.clone();
        shared.on_end(Box::new(move |end| {
            assert_eq!(
                end,
                &SessionEnd::Disconnected {
                    reason_code: None,
                    description: "bye".into()
                }
            );
            early.fetch_add(1, Ordering::SeqCst);
        }));
        shared.record_end_reason(SessionEnd::Disconnected {
            reason_code: None,
            description: "bye".into(),
        });
        // A later reason never overwrites the first one.
        shared.record_end_reason(SessionEnd::Failed {
            cause: EndCause::Other,
            error: "late".into(),
        });
        assert_eq!(
            calls.load(Ordering::SeqCst),
            0,
            "not before the session ends"
        );
        shared.finish();
        assert_eq!(calls.load(Ordering::SeqCst), 1);

        let late = calls.clone();
        shared.on_end(Box::new(move |_| {
            late.fetch_add(1, Ordering::SeqCst);
        }));
        assert_eq!(
            calls.load(Ordering::SeqCst),
            2,
            "late listener runs immediately"
        );
    }

    fn io_error(kind: std::io::ErrorKind) -> russh::Error {
        russh::Error::IO(std::io::Error::from(kind))
    }

    #[test]
    fn a_russh_error_is_sorted_by_what_ended_the_connection() {
        use std::io::ErrorKind;
        for (err, cause) in [
            (io_error(ErrorKind::UnexpectedEof), EndCause::PeerClosed),
            (russh::Error::HUP, EndCause::PeerClosed),
            (io_error(ErrorKind::ConnectionReset), EndCause::Reset),
            (io_error(ErrorKind::ConnectionAborted), EndCause::Reset),
            (io_error(ErrorKind::BrokenPipe), EndCause::Reset),
            (io_error(ErrorKind::TimedOut), EndCause::TimedOut),
            (russh::Error::KeepaliveTimeout, EndCause::TimedOut),
            (io_error(ErrorKind::PermissionDenied), EndCause::Other),
            (russh::Error::Kex, EndCause::Other),
        ] {
            assert_eq!(EndCause::of(&err), cause, "{err}");
        }
    }

    /// Runs a handler's `disconnected` hook with `reason` and returns the end it published.
    async fn end_after(reason: DisconnectReason<russh::Error>) -> SessionEnd {
        end_of(false, reason).await
    }

    async fn end_of(initial_kex_done: bool, reason: DisconnectReason<russh::Error>) -> SessionEnd {
        let shared = Arc::new(SessionShared::new(
            crate::events::channel(),
            ResourceProbe::new(),
            None,
            None,
        ));
        let mut ended = shared.subscribe_end();
        let mut handler = ClientHandler::new(
            HostKeyContext {
                host: "h".into(),
                port: 22,
            },
            Arc::new(crate::verifier::PinnedHostKeys::new([])),
            shared,
        );
        handler.initial_kex_done = initial_kex_done;
        let _ = russh::client::Handler::disconnected(&mut handler, reason).await;
        drop(handler);
        let end = ended.borrow_and_update().clone();
        end.expect("the end is published once the handler is dropped")
    }

    #[tokio::test]
    async fn an_early_eof_ends_the_session_as_peer_closed_and_keeps_the_raw_text() {
        let end = end_after(DisconnectReason::Error(russh::Error::IO(
            std::io::Error::new(std::io::ErrorKind::UnexpectedEof, "early eof"),
        )))
        .await;
        assert_eq!(
            end,
            SessionEnd::Failed {
                cause: EndCause::PeerClosed,
                error: "early eof".into()
            }
        );
        assert_eq!(end.describe(), "connection lost: early eof");
    }

    #[tokio::test]
    async fn a_reset_ends_the_session_as_reset() {
        let end = end_after(DisconnectReason::Error(io_error(
            std::io::ErrorKind::ConnectionReset,
        )))
        .await;
        assert!(matches!(
            end,
            SessionEnd::Failed {
                cause: EndCause::Reset,
                ..
            }
        ));
    }

    #[tokio::test]
    async fn a_changed_key_on_rekey_is_reported_in_the_end_reason() {
        let end = end_of(true, DisconnectReason::Error(russh::Error::UnknownKey)).await;
        assert_eq!(
            end,
            SessionEnd::Failed {
                cause: EndCause::Other,
                error: "the server presented a different host key during a key exchange".into()
            }
        );

        // A key refused on the initial exchange keeps its own report.
        let end = end_of(false, DisconnectReason::Error(russh::Error::UnknownKey)).await;
        assert_eq!(
            end,
            SessionEnd::Failed {
                cause: EndCause::Other,
                error: russh::Error::UnknownKey.to_string()
            }
        );
    }

    #[tokio::test]
    async fn a_server_disconnect_keeps_its_reason_code_and_message() {
        let end = end_after(DisconnectReason::ReceivedDisconnect(
            russh::client::RemoteDisconnectInfo {
                reason_code: russh::Disconnect::TooManyConnections,
                message: "try later".into(),
                lang_tag: String::new(),
            },
        ))
        .await;
        assert_eq!(
            end,
            SessionEnd::Disconnected {
                reason_code: Some(12),
                description: "try later".into()
            }
        );
        assert_eq!(end.describe(), "disconnected: try later");
    }

    #[tokio::test]
    async fn a_failed_call_finds_the_servers_disconnect_message_once_it_is_recorded() {
        let shared = Arc::new(SessionShared::new(
            crate::events::channel(),
            ResourceProbe::new(),
            None,
            None,
        ));
        assert_eq!(shared.peek_server_disconnect(), None);
        let late = shared.clone();
        tokio::spawn(async move {
            tokio::time::sleep(std::time::Duration::from_millis(20)).await;
            late.record_end_reason(SessionEnd::Disconnected {
                reason_code: Some(2),
                description: "Too many authentication failures".into(),
            });
            late.finish();
        });
        assert_eq!(
            shared.server_disconnect().await,
            Some((Some(2), "Too many authentication failures".into()))
        );

        let failed = SessionShared::new(crate::events::channel(), ResourceProbe::new(), None, None);
        failed.record_end_reason(SessionEnd::Failed {
            cause: EndCause::Other,
            error: "x".into(),
        });
        assert_eq!(failed.peek_server_disconnect(), None);
    }
}
