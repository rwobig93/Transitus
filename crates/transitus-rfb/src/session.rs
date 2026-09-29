//! Session-level state that outlives the handshake, including the
//! persistent weak-auth warning flag (`security.md` section 4).

use crate::error::RfbError;
use crate::handshake::HandshakeState;
use crate::security::SecurityRegistry;
use crate::version::ProtocolVersion;

/// State carried for the life of an RFB connection.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SessionState {
    /// The negotiated protocol version.
    pub version: ProtocolVersion,
    /// The negotiated security type's wire id.
    pub security_type: u8,
    /// Set once, for the life of the session, when the negotiated security
    /// type leaves the connection without transport confidentiality (`None`
    /// or classic VNC auth). 7-9 surfaces this as a non-dismissable
    /// indicator for the session's duration, not a one-time toast (this
    /// item's brief step 4; `security.md` section 4's DES-only warning
    /// requirement).
    pub weak_auth: bool,
}

impl SessionState {
    /// Builds session state from a completed handshake, looking up the
    /// negotiated security type's [`crate::security::SecurityType::is_weak`]
    /// flag in `registry`. This works for any registered security type,
    /// including ones 7-8 adds later - the flag is derived from the trait,
    /// not a hardcoded list of ids, so a strong future type (e.g. VeNCrypt
    /// with TLS) correctly leaves the flag unset even though this item does
    /// not implement it.
    pub fn from_handshake(
        state: HandshakeState,
        registry: &SecurityRegistry,
    ) -> Result<Self, RfbError> {
        let HandshakeState::Authenticated {
            version,
            security_type,
        } = state
        else {
            return Err(RfbError::InvalidTransition(
                "SessionState::from_handshake requires an Authenticated handshake",
            ));
        };

        // A security type absent from the registry cannot have been chosen
        // by `Handshake::choose_security_type` (it only ever selects ids
        // present in the registry it was given), so this only happens if a
        // caller hand-builds a `HandshakeState::Authenticated` directly with
        // a type never registered anywhere. Treat that defensively as weak
        // rather than panicking or silently trusting an unknown type.
        let weak_auth = registry
            .get(security_type)
            .map(|security_type| security_type.is_weak())
            .unwrap_or(true);

        Ok(Self {
            version,
            security_type,
            weak_auth,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::security::SecurityType;
    use std::sync::Arc;

    /// A hypothetical strong future security type (VeNCrypt's real id),
    /// standing in for 7-8's not-yet-implemented registrations to prove the
    /// weak-auth flag is derived from the framework, not a hardcoded list.
    struct StrongFutureSecurity;

    impl SecurityType for StrongFutureSecurity {
        fn id(&self) -> u8 {
            19
        }
        fn name(&self) -> &'static str {
            "VeNCrypt (stub)"
        }
        fn is_weak(&self) -> bool {
            false
        }
    }

    #[test]
    fn none_and_vnc_auth_set_the_weak_auth_flag() {
        let registry = SecurityRegistry::with_baseline();
        for security_type in [1u8, 2u8] {
            let state = HandshakeState::Authenticated {
                version: ProtocolVersion::Rfb38,
                security_type,
            };
            let session = SessionState::from_handshake(state, &registry).unwrap();
            assert!(
                session.weak_auth,
                "security type {security_type} should be weak"
            );
        }
    }

    #[test]
    fn a_framework_level_strong_security_type_leaves_the_flag_unset() {
        let mut registry = SecurityRegistry::with_baseline();
        registry.register(Arc::new(StrongFutureSecurity));

        let state = HandshakeState::Authenticated {
            version: ProtocolVersion::Rfb38,
            security_type: 19,
        };
        let session = SessionState::from_handshake(state, &registry).unwrap();
        assert!(!session.weak_auth);
    }

    #[test]
    fn from_handshake_rejects_a_non_authenticated_state_without_panicking() {
        let registry = SecurityRegistry::with_baseline();
        let state = HandshakeState::AwaitingVersion;
        let err = SessionState::from_handshake(state, &registry).unwrap_err();
        assert!(matches!(err, RfbError::InvalidTransition(_)));
    }
}
