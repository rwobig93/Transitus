//! [`SshTransport`]: the `transitus_proto` [`Transport`] implementation for SSH, plus the
//! keepalive hooks it registers with the 2-6 scheduler.
//!
//! Semantics (from 2-6): an unsolicited disconnect (server gone, network drop, server-sent
//! `SSH_MSG_DISCONNECT`) moves the state to `Failed(ErrorKind::Io)` and emits
//! `TransportEvent::Disconnected`; `Closed` is reserved for an explicit [`Transport::close`].
//! There is no auto-reconnect here - that is `ConnectionLifecycle`'s opt-in policy.
//!
//! Keepalive: [`SshTransport::keepalive`] returns the session's `KeepaliveProfile` with
//! [`KeepaliveHooks`] for `ConnectionLifecycle::spawn`: the protocol hook sends
//! `keepalive@openssh.com` with want-reply (a missing reply counts as a miss), the custom hook
//! writes the configured payload through the session channel like user input. TCP keepalive
//! is applied once at connect ([`SshClient::connect`]). russh's own keepalive timer is left
//! off so there is exactly one keepalive driver.

use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, Weak};

use tokio::sync::broadcast;
use transitus_core::model::{KeepaliveProfile, KeepaliveSequence};
use transitus_proto::keepalive::{CustomKeepaliveHook, KeepaliveHooks, ProtocolKeepaliveHook};
use transitus_proto::transport::{
    ConnectTarget, ErrorKind, Transport, TransportError, TransportEvent, TransportHalves,
    TransportState,
};

use crate::auth::{AuthRegistry, AuthSuccess};
use crate::client::{SshClient, SshConnectConfig};
use crate::error::SshError;
use crate::events::SshEvent;
use crate::prompt::AuthPrompter;
use crate::pty::{SessionControl, SessionRequest, SshChannelReader, SshChannelWriter};
use crate::resources::{Resource, ResourceProbe};
use crate::verifier::HostKeyVerifier;

const EVENTS_CAPACITY: usize = 32;

/// A connected session: the client plus its session channel's control handle.
struct Live {
    client: Arc<SshClient>,
    control: SessionControl,
}

type LiveSlot = Arc<Mutex<Option<Live>>>;

fn lock<T>(mutex: &Mutex<T>) -> std::sync::MutexGuard<'_, T> {
    mutex
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
}

/// Shared state/event plumbing, cloned into the session-end listener.
#[derive(Clone)]
struct StateCell {
    state: Arc<Mutex<TransportState>>,
    events: broadcast::Sender<TransportEvent>,
}

impl StateCell {
    fn get(&self) -> TransportState {
        *lock(&self.state)
    }

    /// Sets the state and emits `StateChanged` if it actually changed.
    fn set(&self, new_state: TransportState) {
        let changed = {
            let mut state = lock(&self.state);
            let changed = *state != new_state;
            *state = new_state;
            changed
        };
        if changed {
            let _ = self.events.send(TransportEvent::StateChanged(new_state));
        }
    }
}

/// SSH implementation of [`Transport`]: connect = TCP + handshake + auth + session channel.
pub struct SshTransport {
    config: SshConnectConfig,
    verifier: Arc<dyn HostKeyVerifier>,
    registry: AuthRegistry,
    prompter: Arc<dyn AuthPrompter>,
    request: SessionRequest,
    cell: StateCell,
    live: LiveSlot,
    io: Option<(SshChannelReader, SshChannelWriter)>,
    closing: Arc<AtomicBool>,
    auth: Option<AuthSuccess>,
}

impl SshTransport {
    pub fn new(
        config: SshConnectConfig,
        verifier: Arc<dyn HostKeyVerifier>,
        registry: AuthRegistry,
        prompter: Arc<dyn AuthPrompter>,
        request: SessionRequest,
    ) -> Self {
        Self {
            config,
            verifier,
            registry,
            prompter,
            request,
            cell: StateCell {
                state: Arc::new(Mutex::new(TransportState::Closed)),
                events: broadcast::channel(EVENTS_CAPACITY).0,
            },
            live: Arc::new(Mutex::new(None)),
            io: None,
            closing: Arc::new(AtomicBool::new(false)),
            auth: None,
        }
    }

    /// SSH-specific events (banner, negotiated algorithms, auth method, warnings).
    pub fn subscribe_ssh_events(&self) -> broadcast::Receiver<SshEvent> {
        self.config.events.subscribe()
    }

    /// Which auth method succeeded on the current/last connection (for the status bar).
    pub fn authenticated(&self) -> Option<&AuthSuccess> {
        self.auth.as_ref()
    }

    /// The live client, for opening further channels (forwarding, SFTP) on this connection.
    pub fn client(&self) -> Option<Arc<SshClient>> {
        lock(&self.live).as_ref().map(|live| live.client.clone())
    }

    pub fn resource_probe(&self) -> ResourceProbe {
        self.config.probe.clone()
    }

    /// The session's keepalive profile paired with SSH hooks, ready for
    /// `ConnectionLifecycle::spawn`. `None` when no profile is configured.
    pub fn keepalive(&self) -> Option<(KeepaliveProfile, KeepaliveHooks)> {
        self.config
            .keepalive
            .clone()
            .map(|profile| (profile, self.keepalive_hooks()))
    }

    /// Hooks for the 2-6 keepalive scheduler. They hold only a weak reference to the
    /// connection, so a running scheduler never keeps a closed session alive.
    pub fn keepalive_hooks(&self) -> KeepaliveHooks {
        let reply_timeout = self.config.keepalive_reply_timeout;
        let ping_slot = Arc::downgrade(&self.live);
        let write_slot = Arc::downgrade(&self.live);
        KeepaliveHooks {
            protocol: Some(ProtocolKeepaliveHook::new(move || {
                let client = live_client(&ping_slot);
                async move {
                    let client = client.ok_or(TransportError::Closed)?;
                    client
                        .ping(reply_timeout)
                        .await
                        .map_err(|err| TransportError::Keepalive(err.to_string()))
                }
            })),
            custom_write: Some(CustomKeepaliveHook::new(move |payload| {
                let control = live_control(&write_slot);
                async move {
                    let control = control.ok_or(TransportError::Closed)?;
                    let bytes = keepalive_bytes(&payload)?;
                    control
                        .send(bytes)
                        .await
                        .map_err(|err| TransportError::Keepalive(err.to_string()))
                }
            })),
        }
    }

    fn release(&mut self) -> Option<Live> {
        self.io = None;
        lock(&self.live).take()
    }
}

/// Connect, authenticate and open the session channel. A free function over owned inputs:
/// holding `&SshTransport` across an await would require the transport to be `Sync`.
async fn establish(
    config: SshConnectConfig,
    verifier: Arc<dyn HostKeyVerifier>,
    registry: AuthRegistry,
    prompter: Arc<dyn AuthPrompter>,
    request: SessionRequest,
) -> Result<(SshClient, AuthSuccess, crate::pty::SshSession), SshError> {
    let mut client = SshClient::connect(config, verifier).await?;
    let success = client.authenticate(&registry, prompter).await?;
    let session = client.open_session(&request).await?;
    Ok((client, success, session))
}

fn live_client(slot: &Weak<Mutex<Option<Live>>>) -> Option<Arc<SshClient>> {
    let slot = slot.upgrade()?;
    let live = lock(&slot);
    live.as_ref().map(|live| live.client.clone())
}

fn live_control(slot: &Weak<Mutex<Option<Live>>>) -> Option<SessionControl> {
    let slot = slot.upgrade()?;
    let live = lock(&slot);
    live.as_ref().map(|live| live.control.clone())
}

/// Bytes for a custom keepalive payload. Key names cover what keepalive profiles use; an
/// unknown name is an error rather than a silently wrong byte.
pub fn keepalive_bytes(payload: &KeepaliveSequence) -> Result<Vec<u8>, TransportError> {
    match payload {
        KeepaliveSequence::Text(text) => Ok(text.clone().into_bytes()),
        KeepaliveSequence::Keys(keys) => {
            let mut bytes = Vec::new();
            for key in keys {
                let encoded = key_bytes(key).ok_or_else(|| {
                    TransportError::Keepalive(format!("unknown keepalive key `{key}`"))
                })?;
                bytes.extend_from_slice(&encoded);
            }
            Ok(bytes)
        }
    }
}

fn key_bytes(name: &str) -> Option<Vec<u8>> {
    let lower = name.to_ascii_lowercase();
    let fixed: &[u8] = match lower.as_str() {
        "enter" | "return" => b"\r",
        "tab" => b"\t",
        "escape" | "esc" => b"\x1b",
        "space" => b" ",
        "backspace" => b"\x7f",
        "nul" | "null" => b"\0",
        _ => {
            if let Some(letter) = lower.strip_prefix("ctrl+")
                && let [byte] = letter.as_bytes()
                && byte.is_ascii_lowercase()
            {
                return Some(vec![byte & 0x1f]);
            }
            let mut chars = name.chars();
            return match (chars.next(), chars.next()) {
                (Some(ch), None) => Some(ch.to_string().into_bytes()),
                _ => None,
            };
        }
    };
    Some(fixed.to_vec())
}

/// Parses `[user@]host[:port]`, `[user@][v6-addr]:port` or a bare IPv6 address.
pub fn parse_target(
    target: &str,
    default_port: u16,
) -> Result<(Option<String>, String, u16), SshError> {
    let invalid = || SshError::InvalidTarget(target.to_owned());
    let trimmed = target.trim();
    let (user, rest) = match trimmed.rsplit_once('@') {
        Some((user, rest)) if !user.is_empty() => (Some(user.to_owned()), rest),
        Some(_) => return Err(invalid()),
        None => (None, trimmed),
    };
    let parse_port = |port: &str| port.parse::<u16>().map_err(|_| invalid());
    let (host, port) = if let Some(bracketed) = rest.strip_prefix('[') {
        let (host, after) = bracketed.split_once(']').ok_or_else(invalid)?;
        let port = match after {
            "" => default_port,
            _ => parse_port(after.strip_prefix(':').ok_or_else(invalid)?)?,
        };
        (host, port)
    } else if rest.matches(':').count() == 1 {
        let (host, port) = rest.split_once(':').ok_or_else(invalid)?;
        (host, parse_port(port)?)
    } else {
        (rest, default_port)
    };
    if host.is_empty() || port == 0 {
        return Err(invalid());
    }
    Ok((user, host.to_owned(), port))
}

impl Transport for SshTransport {
    async fn connect(&mut self, target: ConnectTarget) -> Result<(), TransportError> {
        // A reconnect replaces any previous connection; releasing it is not a disconnect
        // event, so mark it as a local close first.
        self.closing.store(true, Ordering::SeqCst);
        if let Some(previous) = self.release() {
            previous.control.close().await;
            let _ = previous.client.disconnect().await;
        }
        self.closing = Arc::new(AtomicBool::new(false));
        self.cell.set(TransportState::Connecting);

        let mut config = self.config.clone();
        if !target.0.trim().is_empty() {
            let parsed = parse_target(&target.0, self.config.port);
            let (user, host, port) = match parsed {
                Ok(parsed) => parsed,
                Err(err) => {
                    self.cell.set(TransportState::Failed(ErrorKind::Connect));
                    return Err(err.into());
                }
            };
            config.host = host;
            config.port = port;
            if let Some(user) = user {
                config.username = user;
            }
        }

        let established = establish(
            config,
            self.verifier.clone(),
            self.registry.clone(),
            self.prompter.clone(),
            self.request.clone(),
        );
        let (client, success, mut session) = match established.await {
            Ok(established) => established,
            Err(err) => {
                let err = TransportError::from(err);
                self.cell.set(TransportState::Failed(err.kind()));
                return Err(err);
            }
        };

        let closing = self.closing.clone();
        let cell = self.cell.clone();
        client.on_session_end(Box::new(move |end| {
            if closing.load(Ordering::SeqCst) {
                return;
            }
            tracing::info!(reason = %end.describe(), "ssh session ended unexpectedly");
            let _ = cell.events.send(TransportEvent::Disconnected);
            cell.set(TransportState::Failed(ErrorKind::Io));
        }));

        self.io = session.take_io();
        *lock(&self.live) = Some(Live {
            client: Arc::new(client),
            control: session.control(),
        });
        self.auth = Some(success);
        // The session may already have died between establishing and registering the
        // listener (the listener then fired immediately); do not overwrite that.
        if self.cell.get() == TransportState::Connecting {
            self.cell.set(TransportState::Connected);
            Ok(())
        } else {
            self.release();
            Err(TransportError::Io(std::io::Error::new(
                std::io::ErrorKind::ConnectionAborted,
                "ssh session ended during setup",
            )))
        }
    }

    fn split(&mut self) -> TransportHalves {
        let (reader, writer) = self
            .io
            .take()
            .expect("split called before connect, or more than once");
        TransportHalves {
            reader: Box::new(reader),
            writer: Box::new(writer),
        }
    }

    async fn resize(&mut self, cols: u16, rows: u16) -> Result<(), TransportError> {
        let control = live_control(&Arc::downgrade(&self.live)).ok_or(TransportError::Closed)?;
        control
            .resize(u32::from(cols), u32::from(rows))
            .await
            .map_err(TransportError::from)
    }

    async fn close(&mut self) -> Result<(), TransportError> {
        self.closing.store(true, Ordering::SeqCst);
        if let Some(live) = self.release() {
            live.control.close().await;
            let _ = live.client.disconnect().await;
        }
        self.cell.set(TransportState::Closed);
        Ok(())
    }

    fn state(&self) -> TransportState {
        self.cell.get()
    }

    fn subscribe_events(&self) -> broadcast::Receiver<TransportEvent> {
        self.cell.events.subscribe()
    }
}

impl Drop for SshTransport {
    fn drop(&mut self) {
        self.closing.store(true, Ordering::SeqCst);
        let Some(live) = self.release() else {
            return;
        };
        // Best effort: without a runtime the session still ends once its channels drop.
        if let Ok(runtime) = tokio::runtime::Handle::try_current() {
            let guard = self.config.probe.track(Resource::Task);
            runtime.spawn(async move {
                let _guard = guard;
                live.control.close().await;
                let _ = live.client.disconnect().await;
            });
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_targets() {
        assert_eq!(parse_target("host", 22).unwrap(), (None, "host".into(), 22));
        assert_eq!(
            parse_target("alice@host:2222", 22).unwrap(),
            (Some("alice".into()), "host".into(), 2222)
        );
        assert_eq!(
            parse_target("[::1]:2200", 22).unwrap(),
            (None, "::1".into(), 2200)
        );
        assert_eq!(
            parse_target("fe80::1", 22).unwrap(),
            (None, "fe80::1".into(), 22)
        );
        assert_eq!(
            parse_target("a@b@host", 22).unwrap(),
            (Some("a@b".into()), "host".into(), 22)
        );
        for bad in [
            "host:0",
            "host:99999",
            "host:abc",
            "@host",
            "[::1",
            ":22",
            "[::1]x",
        ] {
            assert!(parse_target(bad, 22).is_err(), "{bad} should be rejected");
        }
    }

    #[test]
    fn keepalive_payloads_encode_text_and_keys() {
        assert_eq!(
            keepalive_bytes(&KeepaliveSequence::Text("\0".into())).unwrap(),
            b"\0"
        );
        assert_eq!(
            keepalive_bytes(&KeepaliveSequence::Keys(vec![
                "Enter".into(),
                "ctrl+c".into(),
                "Esc".into(),
                "x".into(),
            ]))
            .unwrap(),
            b"\r\x03\x1bx"
        );
        assert!(keepalive_bytes(&KeepaliveSequence::Keys(vec!["Hyper".into()])).is_err());
    }
}
