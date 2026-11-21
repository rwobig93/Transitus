//! What every protocol's server identity check shares: SSH host keys, RDP and FTPS
//! certificates, VNC TLS certificates and RA2 keys. The pinned value is
//! [`crate::storage::Fingerprint`].

use std::time::Duration;

/// How long a server identity question may wait for the user before the connection fails
/// closed.
pub const PROMPT_TIMEOUT: Duration = Duration::from_secs(120);

/// The user's answer to a server identity question.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum TrustDecision {
    /// Trust and pin the identity. For a changed identity this replaces the old pin.
    AcceptAndStore,
    /// Trust for this connection only (an RDP or FTPS session's reconnects included). Not
    /// offered for a changed identity: there it counts as [`TrustDecision::Reject`]
    /// ([`TrustDecision::for_changed`]).
    AcceptOnce,
    Reject,
    /// No interactive user (headless run): refused.
    Unavailable,
}

impl TrustDecision {
    /// What the answer counts as for an identity that differs from its pin. There is no
    /// accept-once for it (the store and the user's decision would diverge), and under the admin
    /// policy that forbids updating a pin (`forbid_update`) no accept at all; either is a
    /// rejection.
    pub fn for_changed(self, forbid_update: bool) -> Self {
        match self {
            Self::AcceptOnce => Self::Reject,
            Self::AcceptAndStore if forbid_update => Self::Reject,
            other => other,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_changed_identity_is_never_accepted_once_nor_updated_under_the_policy() {
        use TrustDecision::*;
        for (given, forbid_update, expected) in [
            (AcceptOnce, false, Reject),
            (AcceptOnce, true, Reject),
            (AcceptAndStore, false, AcceptAndStore),
            (AcceptAndStore, true, Reject),
            (Reject, false, Reject),
            (Unavailable, false, Unavailable),
            (Unavailable, true, Unavailable),
        ] {
            assert_eq!(
                given.for_changed(forbid_update),
                expected,
                "{given:?} with forbid_update {forbid_update}"
            );
        }
    }
}
