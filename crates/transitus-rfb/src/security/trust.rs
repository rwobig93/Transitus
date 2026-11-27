//! Server identity trust for VeNCrypt TLS certificates and RA2 RSA public keys.
//!
//! Which identity is trusted, changed or unknown is the pin-first ladder of RDP and FTPS
//! ([`KnownCertificates::check`]); the answers follow the SSH host-key policy
//! (`transitus-ssh` `hostkey.rs`). Decision order for a presented identity:
//! 1. Pinned fingerprint for (host, port, kind) matches: accept.
//! 2. A different fingerprint is pinned, for the same kind or, when that kind has no pin, for
//!    the other kind of the same host and port (a TLS server now presenting an RA2 key, or the
//!    reverse): the identity CHANGED, even when the OS trust store validates the new TLS
//!    certificate. Ask the [`IdentityPrompter`]
//!    with the previous fingerprint (bounded by [`ServerTrust::with_prompt_timeout`]). Only
//!    [`TrustDecision::AcceptAndStore`] continues, and it replaces the pin; there is no
//!    accept-once for a changed identity, so the store and the user's decision never diverge.
//!    Anything else (reject, no prompter, timeout) fails closed with
//!    [`UntrustedReason::Changed`] and keeps the old pin. With the admin policy
//!    ([`ServerTrust::with_forbid_changed_update`]) not even that continues: the prompter is
//!    asked so the user is told, but every answer fails closed.
//! 3. Nothing pinned and a TLS certificate that validates against the OS trust store: accept.
//! 4. Unknown: ask the [`IdentityPrompter`] the same way, with no previous fingerprint;
//!    persist the pin on [`TrustDecision::AcceptAndStore`], or trust for this connection on
//!    [`TrustDecision::AcceptOnce`]. No prompter, a timeout or a rejection fails closed - a
//!    self-signed certificate is never accepted silently.
//!
//! Every check runs before any credential or RFB byte is exchanged over the new channel.
//!
//! The same as `transitus_proto::certificate_trust` (RDP, FTPS): SHA-256 over the DER
//! certificate, handshake signatures verified against the presented certificate, OS store
//! validation (expiry included) for an unpinned endpoint only, the ladder above, and
//! [`TrustDecision::for_changed`] for a change and the admin policy. [`ServerTrust`] stays
//! its own type because VNC differs where the shared `CertificateTrust` cannot follow:
//! - RA2 presents an RSA public key, not a certificate, pinned next to the TLS certificate per
//!   (host, port, [`IdentityKind`]) with the vendor display form ([`PinStore`]); the shared
//!   pins hold one certificate per endpoint, so moving would orphan or mix the stored pins.
//! - The prompt is answered inside the security handshake, bounded by the prompt timeout and
//!   left out of the connect timeout; the shared trust refuses the handshake and the app
//!   retries after the decision.
//! - Accept-once lasts for the one connection, where the shared trust remembers it for the
//!   session's reconnects; VNC asks again instead, which is stricter.
//! - An accepted unknown identity whose pin cannot be written still connects this once (as
//!   SSH), where RDP and FTPS report the write error; the user accepted it either way.

use std::collections::HashMap;
use std::fmt;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use tokio::sync::watch;
use transitus_proto::certificate_trust::{KnownCertificates, TrustProblem};

use crate::error::RfbError;

/// Boxed future used by the [`IdentityPrompter`] callback.
pub use transitus_proto::BoxFuture;

/// The SHA-256 fingerprint that gets pinned.
pub use transitus_proto::Fingerprint;
/// Default bound on how long an identity prompt may wait for the user.
pub use transitus_proto::PROMPT_TIMEOUT as DEFAULT_PROMPT_TIMEOUT;
/// The user's answer to an identity prompt (the one SSH, RDP and FTPS use too).
pub use transitus_proto::TrustDecision;

/// What kind of server identity was presented.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum IdentityKind {
    /// End-entity certificate of a VeNCrypt TLS/X509 subtype (fingerprint over the DER).
    TlsCertificate,
    /// RA2/RA2ne RSA public key (fingerprint over the wire encoding: length, modulus, exponent).
    Ra2PublicKey,
}

impl IdentityKind {
    pub const ALL: [Self; 2] = [Self::TlsCertificate, Self::Ra2PublicKey];
}

/// An identity the server presented, for the prompt UI and the error path.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PresentedIdentity {
    pub host: String,
    pub port: u16,
    pub kind: IdentityKind,
    /// SHA-256 fingerprint; this is what gets pinned.
    pub fingerprint: Fingerprint,
    /// What the user compares against the server's own display: the SHA-256 fingerprint for
    /// TLS, and for RA2 the RealVNC format (first 8 bytes of SHA-1 over the wire key, `xx-xx-..`,
    /// the format TigerVNC's `CSecurityRSAAES::verifyServer` shows "so users can compare").
    pub display_fingerprint: String,
    /// Why OS trust-store validation failed (TLS only).
    pub chain_error: Option<String>,
}

impl PresentedIdentity {
    /// The display form worth storing with the pin: `None` when it is just the pinned SHA-256
    /// form (TLS).
    pub fn pin_display(&self) -> Option<&str> {
        Some(self.display_fingerprint.as_str())
            .filter(|display| *display != self.fingerprint.to_string())
    }
}

/// The identity a connection accepted, kept for display after the trust check.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ServerIdentity {
    pub kind: IdentityKind,
    /// The fingerprint in the form the trust prompt shows ([`PresentedIdentity::display_fingerprint`]).
    pub fingerprint: String,
}

impl From<&PresentedIdentity> for ServerIdentity {
    fn from(presented: &PresentedIdentity) -> Self {
        Self {
            kind: presented.kind,
            fingerprint: presented.display_fingerprint.clone(),
        }
    }
}

/// UI callback for server identities that need the user (the VNC session layer wires it to the in-tab prompt).
///
/// `previous` is `None` for an unknown identity and the pinned fingerprint for one that
/// CHANGED - the prompt must then say so and show both fingerprints. For a changed identity
/// only [`TrustDecision::AcceptAndStore`] (replace the pin) continues; every other answer,
/// including [`TrustDecision::AcceptOnce`], closes the connection.
pub trait IdentityPrompter: Send + Sync {
    fn confirm_identity<'a>(
        &'a self,
        identity: &'a PresentedIdentity,
        previous: Option<Fingerprint>,
    ) -> BoxFuture<'a, TrustDecision>;

    /// Whether the password may go to a server over a security type that does not check the
    /// server's identity (asked only by a negotiation that guards against downgrades, see
    /// [`crate::security::SecurityNegotiator::guard_unverified_servers`]). Without a user nobody
    /// agrees, so the default refuses.
    fn confirm_unverified_login<'a>(&'a self, _login: &'a UnverifiedLogin) -> BoxFuture<'a, bool> {
        Box::pin(async { false })
    }
}

/// A password about to go to a server that has not proven its identity: the endpoint and the
/// negotiated security type.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UnverifiedLogin {
    pub host: String,
    pub port: u16,
    pub security_type: u8,
}

impl UnverifiedLogin {
    /// The security type's display name, or its number when this crate does not name it.
    pub fn security_name(&self) -> String {
        super::security_type_name(self.security_type)
            .map_or_else(|| format!("type {}", self.security_type), str::to_owned)
    }
}

/// Prompter for headless use: unknown and changed identities are refused.
#[derive(Debug, Clone, Copy, Default)]
pub struct NoIdentityPrompter;

impl IdentityPrompter for NoIdentityPrompter {
    fn confirm_identity<'a>(
        &'a self,
        _identity: &'a PresentedIdentity,
        _previous: Option<Fingerprint>,
    ) -> BoxFuture<'a, TrustDecision> {
        Box::pin(async { TrustDecision::Unavailable })
    }
}

/// The fingerprint form a server shows for its own identity, kept next to a pin so a changed
/// identity can be compared with what the user saw before. Public information, not a secret.
pub struct PinDisplay;

impl PinDisplay {
    /// Longest text kept.
    pub const MAX_LEN: usize = 128;

    /// `text` cut to [`Self::MAX_LEN`], or `None` when it is empty or holds anything but
    /// printable ASCII without spaces (so it stays one field of a pin line).
    pub fn clean(text: &str) -> Option<String> {
        if text.is_empty() || !text.bytes().all(|b| b.is_ascii_graphic()) {
            return None;
        }
        Some(text.chars().take(Self::MAX_LEN).collect())
    }
}

/// Persistent pins keyed by (host, port, kind). the VNC session layer provides the on-disk implementation.
pub trait PinStore: Send + Sync {
    fn pinned(&self, host: &str, port: u16, kind: IdentityKind) -> Option<Fingerprint>;

    /// The display form of the pinned identity, when it was stored with the pin.
    fn pinned_display(&self, host: &str, port: u16, kind: IdentityKind) -> Option<String>;

    /// Pins `fingerprint`, replacing an earlier pin for the same server and kind. `display` is
    /// kept only when [`PinDisplay::clean`] accepts it.
    fn pin(
        &self,
        host: &str,
        port: u16,
        kind: IdentityKind,
        fingerprint: Fingerprint,
        display: Option<&str>,
    ) -> Result<(), String>;

    /// Removes the pin of this server and kind; whether there was one.
    fn forget(&self, _host: &str, _port: u16, _kind: IdentityKind) -> Result<bool, String> {
        Err("this pin store cannot forget identities".into())
    }
}

/// In-memory [`PinStore`] (tests, and sessions that do not persist decisions).
#[derive(Debug, Default)]
pub struct MemoryPinStore {
    pins: Mutex<HashMap<(String, u16, IdentityKind), StoredPin>>,
}

#[derive(Debug)]
struct StoredPin {
    fingerprint: Fingerprint,
    display: Option<String>,
}

impl MemoryPinStore {
    pub fn new() -> Self {
        Self::default()
    }
}

impl PinStore for MemoryPinStore {
    fn pinned(&self, host: &str, port: u16, kind: IdentityKind) -> Option<Fingerprint> {
        let pins = self.pins.lock().unwrap_or_else(|e| e.into_inner());
        pins.get(&(host.to_owned(), port, kind))
            .map(|pin| pin.fingerprint)
    }

    fn pinned_display(&self, host: &str, port: u16, kind: IdentityKind) -> Option<String> {
        let pins = self.pins.lock().unwrap_or_else(|e| e.into_inner());
        pins.get(&(host.to_owned(), port, kind))?.display.clone()
    }

    fn pin(
        &self,
        host: &str,
        port: u16,
        kind: IdentityKind,
        fingerprint: Fingerprint,
        display: Option<&str>,
    ) -> Result<(), String> {
        let mut pins = self.pins.lock().unwrap_or_else(|e| e.into_inner());
        let display = display.and_then(PinDisplay::clean);
        pins.insert(
            (host.to_owned(), port, kind),
            StoredPin {
                fingerprint,
                display,
            },
        );
        Ok(())
    }

    fn forget(&self, host: &str, port: u16, kind: IdentityKind) -> Result<bool, String> {
        let mut pins = self.pins.lock().unwrap_or_else(|e| e.into_inner());
        Ok(pins.remove(&(host.to_owned(), port, kind)).is_some())
    }
}

/// Why a presented identity was refused.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum UntrustedReason {
    /// A different fingerprint is pinned for this server - possible interception - and the
    /// user did not accept the new one (rejected, no prompter or the prompt timed out). The
    /// old pin is kept.
    Changed {
        pinned: Fingerprint,
    },
    /// An unknown identity was rejected by the user.
    Rejected,
    PromptUnavailable,
    PromptTimedOut,
}

/// A refused server identity, carried by [`RfbError::UntrustedServer`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UntrustedServer {
    pub identity: PresentedIdentity,
    pub reason: UntrustedReason,
}

impl fmt::Display for UntrustedServer {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let what = match self.identity.kind {
            IdentityKind::TlsCertificate => "TLS certificate",
            IdentityKind::Ra2PublicKey => "RA2 public key",
        };
        let why = match &self.reason {
            UntrustedReason::Changed { .. } => "differs from the pinned fingerprint",
            UntrustedReason::Rejected => "was rejected by the user",
            UntrustedReason::PromptUnavailable => "is unknown and no one could confirm it",
            UntrustedReason::PromptTimedOut => "is unknown and the confirmation timed out",
        };
        write!(
            f,
            "{what} of {}:{} ({}) {why}",
            self.identity.host, self.identity.port, self.identity.display_fingerprint
        )
    }
}

/// Trust policy: pin store, prompter and prompt timeout. The default fails closed (in-memory
/// store, no prompter).
#[derive(Clone)]
pub struct ServerTrust {
    store: Arc<dyn PinStore>,
    prompter: Arc<dyn IdentityPrompter>,
    prompt_timeout: Duration,
    /// Admin policy: a changed identity is never accepted, whatever the prompter answers.
    forbid_changed_update: bool,
    /// Whether a prompt waits on the user now, so a connect timeout can leave that time out.
    prompting: Arc<watch::Sender<bool>>,
}

impl Default for ServerTrust {
    fn default() -> Self {
        Self::new(
            Arc::new(MemoryPinStore::new()),
            Arc::new(NoIdentityPrompter),
        )
    }
}

impl fmt::Debug for ServerTrust {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ServerTrust")
            .field("prompt_timeout", &self.prompt_timeout)
            .field("forbid_changed_update", &self.forbid_changed_update)
            .finish_non_exhaustive()
    }
}

impl ServerTrust {
    pub fn new(store: Arc<dyn PinStore>, prompter: Arc<dyn IdentityPrompter>) -> Self {
        Self {
            store,
            prompter,
            prompt_timeout: DEFAULT_PROMPT_TIMEOUT,
            forbid_changed_update: false,
            prompting: Arc::new(watch::channel(false).0),
        }
    }

    /// `true` while the prompter is asked.
    pub(crate) fn prompting(&self) -> watch::Receiver<bool> {
        self.prompting.subscribe()
    }

    /// Applies the admin policy that forbids accepting a changed identity: the prompter
    /// is still asked (so the user is told), but even [`TrustDecision::AcceptAndStore`] fails
    /// closed and the old pin is kept. Unknown identities are unaffected.
    pub fn with_forbid_changed_update(mut self, forbid: bool) -> Self {
        self.forbid_changed_update = forbid;
        self
    }

    pub fn with_prompt_timeout(mut self, timeout: Duration) -> Self {
        self.prompt_timeout = timeout;
        self
    }

    pub fn store(&self) -> &Arc<dyn PinStore> {
        &self.store
    }

    /// Whether a TLS certificate or an RA2 key is pinned for `host:port`: the server proved
    /// its identity to this client before.
    pub fn pins_identity(&self, host: &str, port: u16) -> bool {
        IdentityKind::ALL
            .into_iter()
            .any(|kind| self.store.pinned(host, port, kind).is_some())
    }

    /// The pin `identity` is checked against: the one of its own kind, else one of another kind
    /// for the same host and port. A server that proved itself with a TLS certificate and now
    /// presents an RA2 key (or the reverse) has changed its identity; taking it as a first
    /// contact would let an attacker turn the changed-identity refusal into the unknown-identity
    /// question by offering the other kind.
    fn pin_for(&self, identity: &PresentedIdentity) -> Option<Fingerprint> {
        let (host, port) = (identity.host.as_str(), identity.port);
        self.store.pinned(host, port, identity.kind).or_else(|| {
            IdentityKind::ALL
                .into_iter()
                .filter(|kind| *kind != identity.kind)
                .find_map(|kind| self.store.pinned(host, port, kind))
        })
    }

    /// Asks the prompter whether the password may go out over `login`'s security type, within
    /// the prompt timeout; a refusal or a timeout is [`RfbError::PasswordWithheld`].
    pub(crate) async fn consent(&self, login: UnverifiedLogin) -> Result<(), RfbError> {
        let agreed = {
            let _prompting = Prompting::start(&self.prompting);
            tokio::time::timeout(
                self.prompt_timeout,
                self.prompter.confirm_unverified_login(&login),
            )
            .await
        };
        match agreed {
            Ok(true) => Ok(()),
            Ok(false) | Err(_) => Err(RfbError::PasswordWithheld),
        }
    }

    /// Stores the pin on the blocking pool: a file store waits for a lock another process may
    /// hold, which must not stall the async worker.
    async fn pin(&self, identity: &PresentedIdentity) -> Result<(), String> {
        let store = self.store.clone();
        let host = identity.host.clone();
        let display = identity.pin_display().map(str::to_owned);
        let (port, kind, fingerprint) = (identity.port, identity.kind, identity.fingerprint);
        tokio::task::spawn_blocking(move || {
            store.pin(&host, port, kind, fingerprint, display.as_deref())
        })
        .await
        .unwrap_or_else(|err| Err(err.to_string()))
    }

    /// Applies the decision order in the module docs. `chain_trusted` is true only for a TLS
    /// certificate the OS trust store validated for this host name; it counts only when
    /// nothing is pinned.
    pub(crate) async fn verify(
        &self,
        identity: PresentedIdentity,
        chain_trusted: bool,
    ) -> Result<(), RfbError> {
        let known = KnownCertificates::from_pin(self.pin_for(&identity));
        // The OS store's reason travels in `identity.chain_error`.
        let os_store = || chain_trusted.then_some(()).ok_or_else(String::new);
        // The previous fingerprint the prompt shows: set only for a change.
        let pinned = match known.check(identity.fingerprint, os_store) {
            Ok(()) => return Ok(()),
            Err(TrustProblem::Changed { pinned }) => Some(pinned),
            Err(TrustProblem::Unknown { .. }) => None,
        };
        let decision = {
            let _prompting = Prompting::start(&self.prompting);
            tokio::time::timeout(
                self.prompt_timeout,
                self.prompter.confirm_identity(&identity, pinned),
            )
            .await
        };
        // A changed identity is never accepted once, nor updated under the admin policy; then
        // the old pin stays.
        let decision = decision.map(|decision| match pinned {
            Some(_) => decision.for_changed(self.forbid_changed_update),
            None => decision,
        });
        let reason = match (decision, pinned) {
            (Ok(TrustDecision::AcceptAndStore), _) => {
                // As in SSH: a failed store keeps the decision for this connection; the next
                // connection prompts again.
                if let Err(error) = self.pin(&identity).await {
                    tracing::warn!(
                        host = %identity.host,
                        port = identity.port,
                        %error,
                        "the accepted server identity could not be pinned"
                    );
                }
                return Ok(());
            }
            (Ok(TrustDecision::AcceptOnce), None) => return Ok(()),
            (
                Ok(TrustDecision::AcceptOnce | TrustDecision::Reject | TrustDecision::Unavailable),
                Some(pinned),
            )
            | (Err(_), Some(pinned)) => UntrustedReason::Changed { pinned },
            (Ok(TrustDecision::Reject), None) => UntrustedReason::Rejected,
            (Ok(TrustDecision::Unavailable), None) => UntrustedReason::PromptUnavailable,
            (Err(_), None) => UntrustedReason::PromptTimedOut,
        };
        Err(RfbError::UntrustedServer(Box::new(UntrustedServer {
            identity,
            reason,
        })))
    }
}

/// Marks a prompt as open until dropped.
struct Prompting<'a>(&'a watch::Sender<bool>);

impl<'a> Prompting<'a> {
    fn start(open: &'a watch::Sender<bool>) -> Self {
        open.send_replace(true);
        Self(open)
    }
}

impl Drop for Prompting<'_> {
    fn drop(&mut self) {
        self.0.send_replace(false);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicUsize, Ordering};
    use transitus_proto::timeout::pausable_timeout;

    struct Scripted {
        answer: TrustDecision,
        calls: AtomicUsize,
        /// The `previous` of every prompt.
        asked: Mutex<Vec<Option<Fingerprint>>>,
    }

    impl IdentityPrompter for Scripted {
        fn confirm_identity<'a>(
            &'a self,
            _identity: &'a PresentedIdentity,
            previous: Option<Fingerprint>,
        ) -> BoxFuture<'a, TrustDecision> {
            self.calls.fetch_add(1, Ordering::SeqCst);
            self.asked.lock().unwrap().push(previous);
            let answer = self.answer;
            Box::pin(async move { answer })
        }
    }

    struct Never;

    impl IdentityPrompter for Never {
        fn confirm_identity<'a>(
            &'a self,
            _identity: &'a PresentedIdentity,
            _previous: Option<Fingerprint>,
        ) -> BoxFuture<'a, TrustDecision> {
            Box::pin(std::future::pending())
        }
    }

    fn identity(data: &[u8]) -> PresentedIdentity {
        PresentedIdentity {
            host: "vnc.test".into(),
            port: 5900,
            kind: IdentityKind::TlsCertificate,
            fingerprint: Fingerprint::of(data),
            display_fingerprint: Fingerprint::of(data).to_string(),
            chain_error: Some("UnknownIssuer".into()),
        }
    }

    fn scripted(answer: TrustDecision) -> (ServerTrust, Arc<Scripted>, Arc<MemoryPinStore>) {
        let prompter = Arc::new(Scripted {
            answer,
            calls: AtomicUsize::new(0),
            asked: Mutex::new(Vec::new()),
        });
        let store = Arc::new(MemoryPinStore::new());
        (
            ServerTrust::new(store.clone(), prompter.clone()),
            prompter,
            store,
        )
    }

    fn reason(result: Result<(), RfbError>) -> UntrustedReason {
        match result {
            Err(RfbError::UntrustedServer(untrusted)) => untrusted.reason,
            other => panic!("expected UntrustedServer, got {other:?}"),
        }
    }

    #[tokio::test(start_paused = true)]
    async fn a_connect_timeout_leaves_out_the_time_a_prompt_waits_on_the_user() {
        let trust = ServerTrust::new(Arc::new(MemoryPinStore::new()), Arc::new(Never));
        let budget = Duration::from_secs(30);
        let started = tokio::time::Instant::now();
        let connect = async {
            tokio::time::sleep(budget / 2).await;
            let verdict = trust.verify(identity(b"cert"), false).await;
            tokio::time::sleep(budget / 3).await;
            verdict
        };
        let verdict = pausable_timeout(budget, trust.prompting(), connect).await;
        assert!(
            matches!(verdict, Some(Err(RfbError::UntrustedServer(_)))),
            "the prompt's own timeout ends it, not the connect timeout"
        );
        assert_eq!(
            started.elapsed(),
            budget / 2 + DEFAULT_PROMPT_TIMEOUT + budget / 3
        );
        assert!(!*trust.prompting().borrow(), "closed again");

        let slow = async {
            tokio::time::sleep(budget / 2).await;
            let _ = trust.verify(identity(b"cert"), false).await;
            tokio::time::sleep(budget / 2 + Duration::from_secs(1)).await;
        };
        assert!(
            pausable_timeout(budget, trust.prompting(), slow)
                .await
                .is_none()
        );
    }

    #[tokio::test]
    async fn the_default_policy_fails_closed_on_an_unknown_identity() {
        let trust = ServerTrust::default();
        let result = trust.verify(identity(b"cert"), false).await;
        assert_eq!(reason(result), UntrustedReason::PromptUnavailable);
    }

    #[tokio::test]
    async fn a_chain_trusted_certificate_needs_no_pin_or_prompt() {
        let (trust, prompter, _) = scripted(TrustDecision::Reject);
        trust.verify(identity(b"cert"), true).await.unwrap();
        assert_eq!(prompter.calls.load(Ordering::SeqCst), 0);
    }

    #[tokio::test]
    async fn a_pinned_server_presenting_another_certificate_the_os_store_trusts_has_changed() {
        let (trust, prompter, store) = scripted(TrustDecision::Reject);
        pin_old(&store);
        let result = trust.verify(identity(b"ca issued"), true).await;
        assert_eq!(
            reason(result),
            UntrustedReason::Changed {
                pinned: Fingerprint::of(b"old")
            }
        );
        assert_eq!(
            *prompter.asked.lock().unwrap(),
            vec![Some(Fingerprint::of(b"old"))],
            "asked as a change, never accepted silently"
        );
        assert_eq!(pinned(&store), Some(Fingerprint::of(b"old")));

        let (trust, _, store) = scripted(TrustDecision::AcceptAndStore);
        let trust = trust.with_forbid_changed_update(true);
        pin_old(&store);
        assert_eq!(
            reason(trust.verify(identity(b"ca issued"), true).await),
            UntrustedReason::Changed {
                pinned: Fingerprint::of(b"old")
            },
            "the admin policy holds even for a certificate the OS store trusts"
        );
        assert_eq!(pinned(&store), Some(Fingerprint::of(b"old")));
    }

    #[tokio::test]
    async fn a_pinned_certificate_the_os_store_also_trusts_needs_no_prompt() {
        let (trust, prompter, store) = scripted(TrustDecision::Reject);
        pin_old(&store);
        trust.verify(identity(b"old"), true).await.unwrap();
        trust.verify(identity(b"old"), false).await.unwrap();
        assert_eq!(prompter.calls.load(Ordering::SeqCst), 0);
    }

    #[tokio::test]
    async fn accept_and_store_pins_and_later_connections_skip_the_prompt() {
        let (trust, prompter, store) = scripted(TrustDecision::AcceptAndStore);
        trust.verify(identity(b"cert"), false).await.unwrap();
        assert_eq!(
            store.pinned("vnc.test", 5900, IdentityKind::TlsCertificate),
            Some(Fingerprint::of(b"cert"))
        );
        trust.verify(identity(b"cert"), false).await.unwrap();
        assert_eq!(prompter.calls.load(Ordering::SeqCst), 1);
    }

    #[tokio::test]
    async fn accept_once_does_not_pin() {
        let (trust, _, store) = scripted(TrustDecision::AcceptOnce);
        trust.verify(identity(b"cert"), false).await.unwrap();
        assert_eq!(
            store.pinned("vnc.test", 5900, IdentityKind::TlsCertificate),
            None
        );
    }

    fn pin_old(store: &MemoryPinStore) {
        store
            .pin(
                "vnc.test",
                5900,
                IdentityKind::TlsCertificate,
                Fingerprint::of(b"old"),
                None,
            )
            .unwrap();
    }

    fn pinned(store: &MemoryPinStore) -> Option<Fingerprint> {
        store.pinned("vnc.test", 5900, IdentityKind::TlsCertificate)
    }

    #[tokio::test]
    async fn a_changed_identity_prompts_with_the_previous_fingerprint_and_accept_replaces_the_pin()
    {
        let (trust, prompter, store) = scripted(TrustDecision::AcceptAndStore);
        pin_old(&store);
        trust.verify(identity(b"new"), false).await.unwrap();
        assert_eq!(
            *prompter.asked.lock().unwrap(),
            vec![Some(Fingerprint::of(b"old"))]
        );
        assert_eq!(pinned(&store), Some(Fingerprint::of(b"new")));
        // The replaced pin matches now: the next connection does not prompt.
        trust.verify(identity(b"new"), false).await.unwrap();
        assert_eq!(prompter.calls.load(Ordering::SeqCst), 1);
    }

    fn vendor_identity(data: &[u8], display: &str) -> PresentedIdentity {
        PresentedIdentity {
            kind: IdentityKind::Ra2PublicKey,
            display_fingerprint: display.into(),
            chain_error: None,
            ..identity(data)
        }
    }

    #[tokio::test]
    async fn presenting_the_other_kind_of_identity_is_a_change_not_a_first_contact() {
        for answer in [
            TrustDecision::Reject,
            TrustDecision::AcceptOnce,
            TrustDecision::Unavailable,
        ] {
            let (trust, prompter, store) = scripted(answer);
            pin_old(&store);
            assert_eq!(
                reason(trust.verify(vendor_identity(b"ra2", "aa-bb"), false).await),
                UntrustedReason::Changed {
                    pinned: Fingerprint::of(b"old")
                },
                "{answer:?}"
            );
            assert_eq!(
                *prompter.asked.lock().unwrap(),
                vec![Some(Fingerprint::of(b"old"))]
            );
            assert_eq!(
                store.pinned("vnc.test", 5900, IdentityKind::Ra2PublicKey),
                None
            );
        }

        let (trust, prompter, store) = scripted(TrustDecision::AcceptAndStore);
        pin_old(&store);
        trust
            .verify(vendor_identity(b"ra2", "aa-bb"), false)
            .await
            .unwrap();
        trust
            .verify(vendor_identity(b"ra2", "aa-bb"), false)
            .await
            .unwrap();
        assert_eq!(prompter.calls.load(Ordering::SeqCst), 1);
        assert_eq!(
            store.pinned("vnc.test", 5900, IdentityKind::Ra2PublicKey),
            Some(Fingerprint::of(b"ra2"))
        );

        let (trust, prompter, store) = scripted(TrustDecision::Reject);
        store
            .pin(
                "vnc.test",
                5900,
                IdentityKind::Ra2PublicKey,
                Fingerprint::of(b"ra2"),
                None,
            )
            .unwrap();
        assert_eq!(
            reason(trust.verify(identity(b"ca issued"), true).await),
            UntrustedReason::Changed {
                pinned: Fingerprint::of(b"ra2")
            },
            "an RA2 pin is not dropped for a certificate the OS store trusts"
        );
        assert_eq!(prompter.calls.load(Ordering::SeqCst), 1);
    }

    #[tokio::test]
    async fn an_accepted_vendor_identity_is_pinned_with_its_display_form_and_replaced_with_it() {
        let (trust, _, store) = scripted(TrustDecision::AcceptAndStore);
        let ra2 = |store: &MemoryPinStore| {
            (
                store.pinned("vnc.test", 5900, IdentityKind::Ra2PublicKey),
                store.pinned_display("vnc.test", 5900, IdentityKind::Ra2PublicKey),
            )
        };
        trust
            .verify(vendor_identity(b"one", "aa-bb-cc"), false)
            .await
            .unwrap();
        assert_eq!(
            ra2(&store),
            (Some(Fingerprint::of(b"one")), Some("aa-bb-cc".into()))
        );
        trust
            .verify(vendor_identity(b"two", "dd-ee-ff"), false)
            .await
            .unwrap();
        assert_eq!(
            ra2(&store),
            (Some(Fingerprint::of(b"two")), Some("dd-ee-ff".into()))
        );
    }

    #[tokio::test]
    async fn a_tls_identity_stores_no_display_form_as_it_is_the_pinned_fingerprint() {
        let (trust, _, store) = scripted(TrustDecision::AcceptAndStore);
        trust.verify(identity(b"cert"), false).await.unwrap();
        assert_eq!(
            store.pinned("vnc.test", 5900, IdentityKind::TlsCertificate),
            Some(Fingerprint::of(b"cert"))
        );
        assert_eq!(
            store.pinned_display("vnc.test", 5900, IdentityKind::TlsCertificate),
            None
        );
    }

    #[test]
    fn the_memory_store_keeps_a_clean_display_form_and_drops_the_rest() {
        let store = MemoryPinStore::new();
        let pin = |display: Option<&str>| {
            store
                .pin(
                    "h",
                    1,
                    IdentityKind::Ra2PublicKey,
                    Fingerprint::of(b"k"),
                    display,
                )
                .unwrap();
            store.pinned_display("h", 1, IdentityKind::Ra2PublicKey)
        };
        assert_eq!(pin(Some("aa-bb")), Some("aa-bb".into()));
        assert_eq!(pin(None), None, "a re-pin without one clears the old form");
        assert_eq!(pin(Some("two words")), None);
        assert_eq!(pin(Some("tab\there")), None);
        assert_eq!(pin(Some("caf\u{e9}")), None);
        assert_eq!(pin(Some("")), None);
        let long = "a".repeat(PinDisplay::MAX_LEN + 50);
        assert_eq!(pin(Some(&long)), Some("a".repeat(PinDisplay::MAX_LEN)));
    }

    #[tokio::test]
    async fn an_unknown_identity_prompts_without_a_previous_fingerprint() {
        let (trust, prompter, _) = scripted(TrustDecision::AcceptOnce);
        trust.verify(identity(b"cert"), false).await.unwrap();
        assert_eq!(*prompter.asked.lock().unwrap(), vec![None]);
    }

    #[tokio::test]
    async fn a_changed_identity_that_is_not_accepted_keeps_the_old_pin_and_fails_closed() {
        // Accept-once is not offered for a changed identity, so it also closes.
        for answer in [
            TrustDecision::Reject,
            TrustDecision::Unavailable,
            TrustDecision::AcceptOnce,
        ] {
            let (trust, prompter, store) = scripted(answer);
            pin_old(&store);
            let result = trust.verify(identity(b"new"), false).await;
            assert_eq!(
                reason(result),
                UntrustedReason::Changed {
                    pinned: Fingerprint::of(b"old")
                },
                "{answer:?}"
            );
            assert_eq!(prompter.calls.load(Ordering::SeqCst), 1);
            assert_eq!(pinned(&store), Some(Fingerprint::of(b"old")), "{answer:?}");
        }
    }

    #[tokio::test]
    async fn the_admin_policy_fails_a_changed_identity_closed_even_when_the_prompter_accepts() {
        let (trust, prompter, store) = scripted(TrustDecision::AcceptAndStore);
        let trust = trust.with_forbid_changed_update(true);
        pin_old(&store);
        let result = trust.verify(identity(b"new"), false).await;
        assert_eq!(
            reason(result),
            UntrustedReason::Changed {
                pinned: Fingerprint::of(b"old")
            }
        );
        // The user is still told (the prompt shows the policy message); the old pin is kept.
        assert_eq!(prompter.calls.load(Ordering::SeqCst), 1);
        assert_eq!(pinned(&store), Some(Fingerprint::of(b"old")));
    }

    #[tokio::test]
    async fn the_admin_policy_leaves_unknown_and_matching_identities_alone() {
        let (trust, _, store) = scripted(TrustDecision::AcceptAndStore);
        let trust = trust.with_forbid_changed_update(true);
        trust.verify(identity(b"cert"), false).await.unwrap();
        assert_eq!(pinned(&store), Some(Fingerprint::of(b"cert")));
        trust.verify(identity(b"cert"), false).await.unwrap();
    }

    #[tokio::test]
    async fn a_changed_identity_without_a_prompter_or_an_answer_fails_closed() {
        let store = Arc::new(MemoryPinStore::new());
        pin_old(&store);
        let trust = ServerTrust::new(store.clone(), Arc::new(NoIdentityPrompter));
        let expected = UntrustedReason::Changed {
            pinned: Fingerprint::of(b"old"),
        };
        assert_eq!(
            reason(trust.verify(identity(b"new"), false).await),
            expected
        );
        assert_eq!(pinned(&store), Some(Fingerprint::of(b"old")));

        let trust = ServerTrust::new(store.clone(), Arc::new(Never))
            .with_prompt_timeout(Duration::from_millis(20));
        assert_eq!(
            reason(trust.verify(identity(b"new"), false).await),
            expected
        );
        assert_eq!(pinned(&store), Some(Fingerprint::of(b"old")));
    }

    /// A store whose writes fail.
    struct ReadOnlyStore;

    impl PinStore for ReadOnlyStore {
        fn pinned(&self, _: &str, _: u16, _: IdentityKind) -> Option<Fingerprint> {
            Some(Fingerprint::of(b"old"))
        }

        fn pinned_display(&self, _: &str, _: u16, _: IdentityKind) -> Option<String> {
            None
        }

        fn pin(
            &self,
            _: &str,
            _: u16,
            _: IdentityKind,
            _: Fingerprint,
            _: Option<&str>,
        ) -> Result<(), String> {
            Err("disk full".into())
        }
    }

    #[test]
    fn forgetting_removes_one_memory_pin_and_a_store_without_support_refuses() {
        let store = MemoryPinStore::new();
        pin_old(&store);
        store
            .pin(
                "vnc.test",
                5900,
                IdentityKind::Ra2PublicKey,
                Fingerprint::of(b"key"),
                None,
            )
            .unwrap();
        assert_eq!(
            store.forget("vnc.test", 5900, IdentityKind::TlsCertificate),
            Ok(true)
        );
        assert_eq!(pinned(&store), None);
        assert_eq!(
            store.pinned("vnc.test", 5900, IdentityKind::Ra2PublicKey),
            Some(Fingerprint::of(b"key")),
            "the other kind stays"
        );
        assert_eq!(
            store.forget("vnc.test", 5900, IdentityKind::TlsCertificate),
            Ok(false)
        );

        assert!(
            ReadOnlyStore
                .forget("vnc.test", 5900, IdentityKind::TlsCertificate)
                .is_err(),
            "the default body refuses"
        );
    }

    #[tokio::test]
    async fn after_forgetting_a_trusted_identity_the_next_connection_asks_again() {
        let (trust, prompter, store) = scripted(TrustDecision::AcceptAndStore);
        trust.verify(identity(b"cert"), false).await.unwrap();
        trust.verify(identity(b"cert"), false).await.unwrap();
        assert_eq!(
            prompter.calls.load(Ordering::SeqCst),
            1,
            "pinned: no prompt"
        );

        assert_eq!(
            store.forget("vnc.test", 5900, IdentityKind::TlsCertificate),
            Ok(true)
        );
        trust.verify(identity(b"cert"), false).await.unwrap();
        assert_eq!(prompter.calls.load(Ordering::SeqCst), 2);
        assert_eq!(
            *prompter.asked.lock().unwrap(),
            vec![None, None],
            "asked as an unknown identity, not a changed one"
        );
    }

    #[tokio::test]
    async fn a_failed_pin_update_keeps_the_decision_for_this_connection_only() {
        let prompter = Arc::new(Scripted {
            answer: TrustDecision::AcceptAndStore,
            calls: AtomicUsize::new(0),
            asked: Mutex::new(Vec::new()),
        });
        let trust = ServerTrust::new(Arc::new(ReadOnlyStore), prompter.clone());
        trust.verify(identity(b"new"), false).await.unwrap();
        // Nothing was persisted, so the next connection asks again.
        trust.verify(identity(b"new"), false).await.unwrap();
        assert_eq!(prompter.calls.load(Ordering::SeqCst), 2);
    }

    #[tokio::test]
    async fn a_rejected_or_unanswered_prompt_fails_closed() {
        let (trust, _, _) = scripted(TrustDecision::Reject);
        let result = trust.verify(identity(b"cert"), false).await;
        assert_eq!(reason(result), UntrustedReason::Rejected);

        let trust = ServerTrust::new(Arc::new(MemoryPinStore::new()), Arc::new(Never))
            .with_prompt_timeout(Duration::from_millis(20));
        let result = trust.verify(identity(b"cert"), false).await;
        assert_eq!(reason(result), UntrustedReason::PromptTimedOut);
    }

    /// A store whose `pin` waits for a release, the way a file store waits for the lock
    /// another instance holds.
    struct LockedStore {
        release: Mutex<std::sync::mpsc::Receiver<()>>,
        pins: MemoryPinStore,
    }

    impl PinStore for LockedStore {
        fn pinned(&self, host: &str, port: u16, kind: IdentityKind) -> Option<Fingerprint> {
            self.pins.pinned(host, port, kind)
        }

        fn pinned_display(&self, host: &str, port: u16, kind: IdentityKind) -> Option<String> {
            self.pins.pinned_display(host, port, kind)
        }

        fn pin(
            &self,
            host: &str,
            port: u16,
            kind: IdentityKind,
            fingerprint: Fingerprint,
            display: Option<&str>,
        ) -> Result<(), String> {
            self.release
                .lock()
                .unwrap()
                .recv_timeout(Duration::from_secs(2))
                .map_err(|err| format!("timed out waiting for the store lock: {err}"))?;
            self.pins.pin(host, port, kind, fingerprint, display)
        }
    }

    #[tokio::test(flavor = "current_thread")]
    async fn a_store_waiting_for_its_lock_delays_only_the_verdict_not_the_runtime() {
        let (release, gate) = std::sync::mpsc::channel();
        let store = Arc::new(LockedStore {
            release: Mutex::new(gate),
            pins: MemoryPinStore::new(),
        });
        let prompter = Arc::new(Scripted {
            answer: TrustDecision::AcceptAndStore,
            calls: AtomicUsize::new(0),
            asked: Mutex::new(Vec::new()),
        });
        let trust = ServerTrust::new(store.clone(), prompter);

        let mut verifying = std::pin::pin!(trust.verify(identity(b"cert"), false));
        for _ in 0..5 {
            tokio::select! {
                _ = &mut verifying => panic!("the verdict arrived while the store was locked"),
                () = tokio::time::sleep(Duration::from_millis(10)) => {}
            }
        }
        release.send(()).unwrap();

        verifying.await.unwrap();
        assert_eq!(
            store.pinned("vnc.test", 5900, IdentityKind::TlsCertificate),
            Some(Fingerprint::of(b"cert"))
        );
    }
}
