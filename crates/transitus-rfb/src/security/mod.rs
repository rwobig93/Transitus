//! Security-type negotiation framework.
//!
//! [`SecurityType`] is a small trait describing a negotiable RFB security type's identity,
//! weak-auth classification and preference rank. VNC authentication implemented `None` ([`NoneSecurity`]) and
//! VNC Authentication ([`VncAuthSecurity`], DES challenge-response); VNC trust adds VeNCrypt
//! ([`VencryptSecurity`], rustls), Tight ([`TightSecurity`]), RealVNC RA2/RA2ne
//! ([`Ra2Security`]), Apple ARD ([`ArdSecurity`]) and UltraVNC MS-Logon II
//! ([`MsLogonIiSecurity`]), all registered by
//! [`SecurityRegistry::with_extended`].
//!
//! [`SecurityNegotiator`] drives every type's exchange (upgrading the stream to TLS or the
//! RA2 AES-EAX layer where the type requires it) and reports [`NegotiatedSecurity`] with its
//! [`Classification`] for the unencrypted-connection warning. Server identities (TLS
//! certificates, RA2 keys) go through [`ServerTrust`]: OS store, pin, prompt - never a silent
//! accept.

mod ard;
mod classification;
mod credentials;
mod ms_logon_ii;
mod negotiate;
mod none;
mod ra2;
mod registry;
mod stream;
mod tight;
mod trust;
mod vencrypt;
mod vnc_auth;

pub use ard::{
    ARD_ID, ArdParams, ArdSecurity, credential_block, encrypt_credentials, legacy_md5_session_key,
};
pub use classification::{Classification, Confidentiality, NegotiatedSecurity};
pub use credentials::Credentials;
pub use ms_logon_ii::{MS_LOGON_II_ID, MsLogonIiParams, MsLogonIiSecurity};
pub use negotiate::{Negotiated, SecurityNegotiator};
pub use none::{NONE_ID, NoneSecurity};
pub use ra2::{Ra2Security, Ra2Stream, Ra2Variant, WireKey};
pub use registry::SecurityRegistry;
pub use stream::SecureStream;
pub use tight::{Capability, TIGHT_ID, TightAuth, TightSecurity, skip_server_init_extension};
pub use trust::{
    BoxFuture, DEFAULT_PROMPT_TIMEOUT, Fingerprint, IdentityKind, IdentityPrompter, MemoryPinStore,
    NoIdentityPrompter, PinDisplay, PinStore, PresentedIdentity, ServerIdentity, ServerTrust,
    TrustDecision, UntrustedReason, UntrustedServer, UnverifiedLogin,
};
pub use vencrypt::{VENCRYPT_ID, VencryptSecurity, VencryptSubtype};
pub use vnc_auth::{
    VNC_AUTH_ID, VncAuthSecurity, perform_vnc_auth, vnc_auth_key, vnc_auth_response,
};

/// The name of the security type with wire id `id`, when this crate implements it.
pub fn security_type_name(id: u8) -> Option<&'static str> {
    SecurityRegistry::with_extended()
        .get(id)
        .map(|security_type| security_type.name())
}

/// A negotiable RFB security type (RFC 6143 section 7.2.1, extended by the
/// community rfbproto registry for values like VeNCrypt).
///
/// Implementations describe only *metadata* the handshake core and session
/// state need: identity, a display name, whether the type leaves the
/// session without transport confidentiality, and a preference rank. The
/// security-specific exchange itself runs in [`SecurityNegotiator`] once the
/// handshake has selected the type.
pub trait SecurityType: Send + Sync {
    /// The wire value of this security type (e.g. `1` = None, `2` = VNC
    /// auth, `19` = VeNCrypt).
    fn id(&self) -> u8;

    /// A short human-readable name for logs and UI.
    fn name(&self) -> &'static str;

    /// Whether negotiating this type leaves the session without transport
    /// confidentiality. `security.md` section 4 requires a persistent,
    /// non-dismissable-without-acknowledgement warning for the life of the
    /// session in that case - see [`crate::session::SessionState::weak_auth`].
    fn is_weak(&self) -> bool;

    /// Rank used by [`SecurityRegistry::choose`]; higher wins, ties go to the higher id.
    /// Encrypting types rank above credentials-only types, which rank above unencrypted ones.
    fn preference(&self) -> u8 {
        0
    }

    /// Whether the type checks the server's identity (a TLS certificate or an RA2 key, through
    /// [`ServerTrust`]) before credentials cross. VeNCrypt counts: its Plain subtype is only
    /// negotiated with an explicit opt-in.
    fn authenticates_server(&self) -> bool {
        false
    }
}
