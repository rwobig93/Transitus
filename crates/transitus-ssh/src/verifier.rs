//! Host key verification hook. Host key policy (TOFU, known_hosts, host CAs, strict KEX)
//! lives in [`hostkey::KnownHostsVerifier`](crate::hostkey::KnownHostsVerifier); this module
//! only defines the hook russh's `check_server_key`/`kex_done` call into and two fail-safe
//! implementations. There is deliberately no accept-anything
//! verifier: [`RejectAllHostKeys`] is the default, and [`PinnedHostKeys`] only accepts keys
//! the caller already trusts (the in-process test server's key, or an admin-pinned key).

use russh::keys::{PublicKey, PublicKeyOrCertificate};
use transitus_proto::restriction::Restriction;

use crate::BoxFuture;
use crate::events::{NegotiatedAlgorithms, SshWarning};

/// Which endpoint a host key is being verified for.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct HostKeyContext {
    pub host: String,
    pub port: u16,
}

/// Outcome of a host key check.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum HostKeyDecision {
    Accept,
    /// Abort the connection; `reason` is shown to the user. `by` is the setting that refused
    /// the key, when a policy value did.
    Reject {
        reason: String,
        by: Option<Restriction>,
    },
}

impl HostKeyDecision {
    /// A rejection no setting is behind.
    pub fn reject(reason: impl Into<String>) -> Self {
        Self::Reject {
            reason: reason.into(),
            by: None,
        }
    }
}

/// Verdict of [`HostKeyVerifier::review_kex`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum KexVerdict {
    Proceed,
    /// Abort the connection; `reason` is shown to the user and `by` is the setting that
    /// refused the algorithms.
    Refuse {
        reason: String,
        by: Option<Restriction>,
    },
}

/// Called once per connection, on the initial key exchange, with the server's host key or
/// host certificate. russh has already verified the exchange signature against this key
/// before the call; the verifier only decides whether the key is trusted for `context`. A
/// rejection aborts the connection with
/// [`SshError::HostKeyRejected`](crate::error::SshError::HostKeyRejected).
///
/// Order within one handshake: [`prepare_algorithms`](Self::prepare_algorithms) before the
/// connection starts, then [`verify_noted`](Self::verify_noted) once the host key is received, then
/// [`review_kex`](Self::review_kex) when the initial key exchange completes (russh calls
/// `kex_done` only after the host key was accepted). A re-key does not ask the verifier: russh
/// itself ends the connection when the server presents another key or certificate than the one
/// accepted here.
pub trait HostKeyVerifier: Send + Sync {
    fn verify<'a>(
        &'a self,
        context: &'a HostKeyContext,
        key: &'a PublicKeyOrCertificate,
    ) -> BoxFuture<'a, HostKeyDecision>;

    /// [`verify`](Self::verify) plus warnings for the UI about a decision taken under degraded
    /// conditions (the accepted key could not be stored, a known_hosts source was unreadable).
    /// The connection handler calls this one, so a wrapping verifier (a test double included)
    /// must forward it or the warnings are lost. Default: `verify` with no warnings.
    fn verify_noted<'a>(
        &'a self,
        context: &'a HostKeyContext,
        key: &'a PublicKeyOrCertificate,
    ) -> BoxFuture<'a, (HostKeyDecision, Vec<SshWarning>)> {
        Box::pin(async move { (self.verify(context, key).await, Vec::new()) })
    }

    /// Adjusts the algorithm preferences for a connection to `context` before the handshake
    /// (host key verification: prefer host key types already known for the host, advertise certificate types
    /// when a host CA is trusted). Must only reorder or add host key algorithms. Default:
    /// unchanged.
    fn prepare_algorithms<'a>(
        &'a self,
        _context: &'a HostKeyContext,
        preferred: russh::Preferred,
    ) -> BoxFuture<'a, russh::Preferred> {
        Box::pin(async move { preferred })
    }

    /// Reviews the algorithms negotiated by the initial key exchange, after
    /// [`verify`](Self::verify) accepted the host key (a policy refusal can follow a TOFU prompt). A refusal
    /// aborts the connection with
    /// [`SshError::KexRefused`](crate::error::SshError::KexRefused). Default: proceed.
    fn review_kex(
        &self,
        _context: &HostKeyContext,
        _negotiated: &NegotiatedAlgorithms,
    ) -> KexVerdict {
        KexVerdict::Proceed
    }
}

/// Default verifier: trusts nothing. Connections fail until the verifier (or a
/// [`PinnedHostKeys`]) is supplied, so a missing wiring step can never silently accept a
/// man-in-the-middle.
#[derive(Clone, Copy, Debug, Default)]
pub struct RejectAllHostKeys;

impl HostKeyVerifier for RejectAllHostKeys {
    fn verify<'a>(
        &'a self,
        context: &'a HostKeyContext,
        _key: &'a PublicKeyOrCertificate,
    ) -> BoxFuture<'a, HostKeyDecision> {
        let reason = format!(
            "no host key verifier is configured for {}:{}",
            context.host, context.port
        );
        Box::pin(async move { HostKeyDecision::reject(reason) })
    }
}

/// Accepts only plain host keys whose key data matches one of the pinned keys (comments are
/// ignored); host certificates are rejected because pinning says nothing about CA trust.
#[derive(Clone, Debug)]
pub struct PinnedHostKeys {
    keys: Vec<PublicKey>,
}

impl PinnedHostKeys {
    pub fn new(keys: impl IntoIterator<Item = PublicKey>) -> Self {
        Self {
            keys: keys.into_iter().collect(),
        }
    }

    fn is_pinned(&self, key: &PublicKey) -> bool {
        self.keys
            .iter()
            .any(|pinned| pinned.key_data() == key.key_data())
    }
}

impl HostKeyVerifier for PinnedHostKeys {
    fn verify<'a>(
        &'a self,
        _context: &'a HostKeyContext,
        key: &'a PublicKeyOrCertificate,
    ) -> BoxFuture<'a, HostKeyDecision> {
        let decision = match key {
            PublicKeyOrCertificate::PublicKey { key, .. } if self.is_pinned(key) => {
                HostKeyDecision::Accept
            }
            PublicKeyOrCertificate::PublicKey { key, .. } => HostKeyDecision::reject(format!(
                "host key {} is not pinned",
                key.fingerprint(russh::keys::HashAlg::Sha256)
            )),
            PublicKeyOrCertificate::Certificate(_) => HostKeyDecision::reject(
                "host certificates are not trusted by a pinned-key verifier",
            ),
        };
        Box::pin(async move { decision })
    }
}
