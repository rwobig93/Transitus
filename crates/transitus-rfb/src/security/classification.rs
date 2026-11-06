//! Per-negotiation confidentiality classification (7-8 step 6).
//!
//! [`NegotiatedSecurity`] records exactly what the security handshake agreed on (including the
//! VeNCrypt subtype, the Tight inner auth and the RA2 variant) and
//! [`NegotiatedSecurity::classification`] is the single source of truth 7-9's UI reads to decide
//! whether the persistent unencrypted/weak-auth warning is shown.

use super::ra2::Ra2Variant;
use super::tight::TightAuth;
use super::vencrypt::VencryptSubtype;

/// How much of the connection an attacker on the network path can read.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Confidentiality {
    /// Nothing is encrypted: None, VNC auth (the DES challenge-response is crackable offline),
    /// Tight (no tunnel) and VeNCrypt Plain (cleartext password).
    Unencrypted,
    /// Credentials are protected during authentication but the session that follows is
    /// plaintext: RA2ne/RA2ne_256 and Apple ARD (type 30).
    CredentialsOnly,
    /// The whole session runs inside an encrypted channel: VeNCrypt TLS/X509 subtypes, RA2 and
    /// RA2_256.
    Encrypted,
}

/// The classification of a negotiated security type.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct Classification {
    pub confidentiality: Confidentiality,
    /// The exchange relies on broken or legacy primitives an eavesdropper can attack offline
    /// (DES for VNC auth, MD5 + AES-ECB + server-chosen DH group for ARD).
    pub legacy_crypto: bool,
}

impl Classification {
    /// True unless the whole session is encrypted - the condition for 7-9's persistent
    /// "unencrypted connection" indicator.
    pub fn is_unencrypted(self) -> bool {
        !matches!(self.confidentiality, Confidentiality::Encrypted)
    }

    /// True when the session is unencrypted or relies on legacy crypto; this is what
    /// [`crate::session::SessionState::weak_auth`] carries.
    pub fn is_weak(self) -> bool {
        self.is_unencrypted() || self.legacy_crypto
    }
}

/// What the security handshake negotiated, down to the sub-negotiation.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum NegotiatedSecurity {
    None,
    VncAuth,
    Tight(TightAuth),
    VeNCrypt(VencryptSubtype),
    Ra2(Ra2Variant),
    /// Apple Remote Desktop (type 30).
    Ard,
    /// UltraVNC MS-Logon II (type 113).
    MsLogonIi,
}

impl NegotiatedSecurity {
    /// The RFB security-type wire id.
    pub fn security_type(self) -> u8 {
        match self {
            Self::None => super::NONE_ID,
            Self::VncAuth => super::VNC_AUTH_ID,
            Self::Tight(_) => super::TIGHT_ID,
            Self::VeNCrypt(_) => super::VENCRYPT_ID,
            Self::Ra2(variant) => variant.id(),
            Self::Ard => super::ARD_ID,
            Self::MsLogonIi => super::MS_LOGON_II_ID,
        }
    }

    /// The confidentiality classification of this negotiation.
    pub fn classification(self) -> Classification {
        use Confidentiality::{CredentialsOnly, Encrypted, Unencrypted};
        let (confidentiality, legacy_crypto) = match self {
            Self::None => (Unencrypted, false),
            Self::VncAuth => (Unencrypted, true),
            Self::Tight(TightAuth::None) => (Unencrypted, false),
            Self::Tight(TightAuth::VncAuth) => (Unencrypted, true),
            // Inside TLS the DES challenge is no longer visible to an eavesdropper.
            Self::VeNCrypt(subtype) if subtype.uses_tls() => (Encrypted, false),
            Self::VeNCrypt(_) => (Unencrypted, false),
            Self::Ra2(variant) if variant.encrypts_session() => (Encrypted, false),
            Self::Ra2(_) => (CredentialsOnly, false),
            Self::Ard | Self::MsLogonIi => (CredentialsOnly, true),
        };
        Classification {
            confidentiality,
            legacy_crypto,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn class(security: NegotiatedSecurity) -> (Confidentiality, bool, bool) {
        let c = security.classification();
        (c.confidentiality, c.legacy_crypto, c.is_weak())
    }

    #[test]
    fn every_implemented_security_type_is_labelled() {
        use Confidentiality::{CredentialsOnly, Encrypted, Unencrypted};
        use NegotiatedSecurity as N;

        assert_eq!(class(N::None), (Unencrypted, false, true));
        assert_eq!(class(N::VncAuth), (Unencrypted, true, true));
        // Tight without TLS is unencrypted whatever the inner auth.
        assert_eq!(class(N::Tight(TightAuth::None)), (Unencrypted, false, true));
        assert_eq!(
            class(N::Tight(TightAuth::VncAuth)),
            (Unencrypted, true, true)
        );

        assert_eq!(
            class(N::VeNCrypt(VencryptSubtype::Plain)),
            (Unencrypted, false, true)
        );
        for subtype in [
            VencryptSubtype::TlsNone,
            VencryptSubtype::TlsVnc,
            VencryptSubtype::TlsPlain,
            VencryptSubtype::X509None,
            VencryptSubtype::X509Vnc,
            VencryptSubtype::X509Plain,
        ] {
            assert_eq!(
                class(N::VeNCrypt(subtype)),
                (Encrypted, false, false),
                "{subtype:?}"
            );
        }

        assert_eq!(class(N::Ra2(Ra2Variant::Ra2)), (Encrypted, false, false));
        assert_eq!(
            class(N::Ra2(Ra2Variant::Ra2_256)),
            (Encrypted, false, false)
        );
        assert_eq!(
            class(N::Ra2(Ra2Variant::Ra2ne)),
            (CredentialsOnly, false, true)
        );
        assert_eq!(
            class(N::Ra2(Ra2Variant::Ra2ne256)),
            (CredentialsOnly, false, true)
        );
        assert_eq!(class(N::Ard), (CredentialsOnly, true, true));
        assert_eq!(class(N::MsLogonIi), (CredentialsOnly, true, true));
    }

    #[test]
    fn wire_ids_match_the_rfbproto_registry() {
        use NegotiatedSecurity as N;
        assert_eq!(N::None.security_type(), 1);
        assert_eq!(N::VncAuth.security_type(), 2);
        assert_eq!(N::Tight(TightAuth::None).security_type(), 16);
        assert_eq!(N::VeNCrypt(VencryptSubtype::X509Vnc).security_type(), 19);
        assert_eq!(N::Ard.security_type(), 30);
        assert_eq!(N::MsLogonIi.security_type(), 113);
        assert_eq!(N::Ra2(Ra2Variant::Ra2).security_type(), 5);
        assert_eq!(N::Ra2(Ra2Variant::Ra2ne).security_type(), 6);
        assert_eq!(N::Ra2(Ra2Variant::Ra2_256).security_type(), 129);
        assert_eq!(N::Ra2(Ra2Variant::Ra2ne256).security_type(), 130);
    }
}
