//! Explicit state machine for the RFC 6143 version + security handshake.
//!
//! Each state only exposes the transitions valid from it; calling a
//! transition against the wrong state returns
//! [`RfbError::InvalidTransition`] rather than panicking. Unit tests below
//! cover both valid transitions and the invalid ones (wrong order, and a
//! server offering a security type this client has no registered support
//! for).

use crate::error::RfbError;
use crate::security::SecurityRegistry;
use crate::version::ProtocolVersion;

/// The offer a server makes during the security handshake: a single
/// server-dictated type on RFB 3.3, or a list the client chooses from on
/// 3.7/3.8 (RFC 6143 section 7.1.2).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SecurityOffer {
    /// RFB 3.3: the server names exactly one security type.
    Single(u8),
    /// RFB 3.7/3.8: the server lists the types it supports; the client
    /// picks one.
    List(Vec<u8>),
}

/// States of the version/security handshake.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum HandshakeState {
    /// Waiting for the server's `RFB xxx.yyy\n` greeting.
    AwaitingVersion,
    /// Version agreed; waiting for the server's security-type offer.
    AwaitingSecurityOffer { version: ProtocolVersion },
    /// A security type has been selected; the security-specific exchange
    /// (e.g. VNC auth's DES challenge-response, a no-op for `None`) and the
    /// server's `SecurityResult` (where the version/type combination sends
    /// one) still need to run.
    SecurityTypeSelected {
        version: ProtocolVersion,
        security_type: u8,
    },
    /// The handshake completed successfully: the security exchange ran and
    /// any `SecurityResult` indicated success.
    Authenticated {
        version: ProtocolVersion,
        security_type: u8,
    },
}

/// Drives the version/security handshake state machine. Owns no I/O
/// itself: [`crate::client::RfbClient`] reads/writes the wire bytes and
/// feeds the results through these transitions.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Handshake {
    state: HandshakeState,
}

impl Default for Handshake {
    fn default() -> Self {
        Self::new()
    }
}

impl Handshake {
    /// A fresh handshake in [`HandshakeState::AwaitingVersion`].
    pub fn new() -> Self {
        Self {
            state: HandshakeState::AwaitingVersion,
        }
    }

    /// The current state.
    pub fn state(&self) -> HandshakeState {
        self.state
    }

    /// Step 1: negotiate the protocol version from the server's greeting.
    /// Valid only from [`HandshakeState::AwaitingVersion`].
    pub fn negotiate_version(
        &mut self,
        server_greeting: &[u8; 12],
    ) -> Result<ProtocolVersion, RfbError> {
        if !matches!(self.state, HandshakeState::AwaitingVersion) {
            return Err(RfbError::InvalidTransition(
                "negotiate_version called outside AwaitingVersion",
            ));
        }
        let version = ProtocolVersion::negotiate(server_greeting)?;
        self.state = HandshakeState::AwaitingSecurityOffer { version };
        Ok(version)
    }

    /// Step 2: choose a security type from the server's offer against the
    /// registry of types this client supports. Valid only from
    /// [`HandshakeState::AwaitingSecurityOffer`]; returns
    /// [`RfbError::NoCommonSecurityType`] (not a panic) when the server
    /// proposes only types this client has no registered support for.
    pub fn choose_security_type(
        &mut self,
        offer: SecurityOffer,
        registry: &SecurityRegistry,
    ) -> Result<u8, RfbError> {
        let HandshakeState::AwaitingSecurityOffer { version } = self.state else {
            return Err(RfbError::InvalidTransition(
                "choose_security_type called outside AwaitingSecurityOffer",
            ));
        };

        let offered: Vec<u8> = match &offer {
            SecurityOffer::Single(id) => vec![*id],
            SecurityOffer::List(ids) => ids.clone(),
        };

        let chosen = registry
            .choose(&offered)
            .ok_or(RfbError::NoCommonSecurityType {
                offered,
                left_out: Vec::new(),
            })?;

        self.state = HandshakeState::SecurityTypeSelected {
            version,
            security_type: chosen,
        };
        Ok(chosen)
    }

    /// Step 3: record that the security-specific exchange and the server's
    /// `SecurityResult` (if this version/type combination sends one) both
    /// succeeded. Valid only from [`HandshakeState::SecurityTypeSelected`].
    pub fn complete(&mut self) -> Result<(ProtocolVersion, u8), RfbError> {
        let HandshakeState::SecurityTypeSelected {
            version,
            security_type,
        } = self.state
        else {
            return Err(RfbError::InvalidTransition(
                "complete called outside SecurityTypeSelected",
            ));
        };
        self.state = HandshakeState::Authenticated {
            version,
            security_type,
        };
        Ok((version, security_type))
    }

    /// True once the handshake has reached [`HandshakeState::Authenticated`].
    pub fn is_authenticated(&self) -> bool {
        matches!(self.state, HandshakeState::Authenticated { .. })
    }
}

/// Whether the server sends a `SecurityResult` message (RFC 6143 section
/// 7.1.3) for the given version/security-type combination.
///
/// Per RFC 6143 Appendix A.1 (3.3) and A.2 (3.7): "If the security-type is
/// 1, for no authentication, the server does not send the SecurityResult
/// message but proceeds directly to the initialization messages" - and this
/// exception applies only to versions 3.3 and 3.7. Version 3.8 always sends
/// `SecurityResult`, including for `None`. Every other security type (VNC
/// auth included) sends `SecurityResult` on every version.
pub fn expects_security_result(version: ProtocolVersion, security_type: u8) -> bool {
    if security_type == crate::security::NONE_ID {
        matches!(version, ProtocolVersion::Rfb38)
    } else {
        true
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn happy_path_walks_awaiting_version_to_authenticated() {
        let mut handshake = Handshake::new();
        assert_eq!(handshake.state(), HandshakeState::AwaitingVersion);

        let version = handshake.negotiate_version(b"RFB 003.008\n").unwrap();
        assert_eq!(version, ProtocolVersion::Rfb38);
        assert_eq!(
            handshake.state(),
            HandshakeState::AwaitingSecurityOffer { version }
        );

        let registry = SecurityRegistry::with_baseline();
        let chosen = handshake
            .choose_security_type(SecurityOffer::List(vec![1, 2]), &registry)
            .unwrap();
        assert_eq!(chosen, 2); // VNC auth preferred over None
        assert_eq!(
            handshake.state(),
            HandshakeState::SecurityTypeSelected {
                version,
                security_type: 2
            }
        );
        assert!(!handshake.is_authenticated());

        let (completed_version, completed_type) = handshake.complete().unwrap();
        assert_eq!(completed_version, version);
        assert_eq!(completed_type, 2);
        assert!(handshake.is_authenticated());
    }

    #[test]
    fn choose_security_type_before_a_version_is_negotiated_is_an_invalid_transition() {
        let mut handshake = Handshake::new();
        let registry = SecurityRegistry::with_baseline();
        let err = handshake
            .choose_security_type(SecurityOffer::Single(1), &registry)
            .unwrap_err();
        assert!(matches!(err, RfbError::InvalidTransition(_)));
        assert_eq!(handshake.state(), HandshakeState::AwaitingVersion);
    }

    #[test]
    fn complete_before_a_security_type_is_chosen_is_an_invalid_transition() {
        let mut handshake = Handshake::new();
        handshake.negotiate_version(b"RFB 003.008\n").unwrap();
        let err = handshake.complete().unwrap_err();
        assert!(matches!(err, RfbError::InvalidTransition(_)));
    }

    #[test]
    fn negotiate_version_twice_is_an_invalid_transition() {
        let mut handshake = Handshake::new();
        handshake.negotiate_version(b"RFB 003.008\n").unwrap();
        let err = handshake.negotiate_version(b"RFB 003.008\n").unwrap_err();
        assert!(matches!(err, RfbError::InvalidTransition(_)));
    }

    #[test]
    fn server_proposing_only_unsupported_security_types_is_rejected_cleanly() {
        let mut handshake = Handshake::new();
        handshake.negotiate_version(b"RFB 003.008\n").unwrap();
        let registry = SecurityRegistry::with_baseline();

        // 19 = VeNCrypt, 16 = Tight - both real rfbproto ids, neither
        // registered in the baseline registry this item ships.
        let err = handshake
            .choose_security_type(SecurityOffer::List(vec![16, 19]), &registry)
            .unwrap_err();

        assert!(matches!(
            err,
            RfbError::NoCommonSecurityType { offered, .. } if offered == vec![16, 19]
        ));
        // The state machine must not have advanced past the offer state.
        assert!(matches!(
            handshake.state(),
            HandshakeState::AwaitingSecurityOffer { .. }
        ));
    }

    #[test]
    fn expects_security_result_matches_rfc_6143_appendix_a() {
        // None (1): no SecurityResult on 3.3/3.7, sent on 3.8.
        assert!(!expects_security_result(ProtocolVersion::Rfb33, 1));
        assert!(!expects_security_result(ProtocolVersion::Rfb37, 1));
        assert!(expects_security_result(ProtocolVersion::Rfb38, 1));

        // VNC auth (2): SecurityResult sent on every version.
        assert!(expects_security_result(ProtocolVersion::Rfb33, 2));
        assert!(expects_security_result(ProtocolVersion::Rfb37, 2));
        assert!(expects_security_result(ProtocolVersion::Rfb38, 2));
    }
}
