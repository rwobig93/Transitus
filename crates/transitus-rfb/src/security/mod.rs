//! Security-type negotiation framework.
//!
//! [`SecurityType`] is a small trait describing a negotiable RFB security
//! type's identity and weak-auth classification. 7-8 implements it for
//! VeNCrypt, Tight, RA2/RA2ne and Apple ARD and registers them in a
//! [`SecurityRegistry`] without touching [`crate::handshake`]'s state
//! machine. This item implements `None` ([`NoneSecurity`]) and VNC
//! Authentication ([`VncAuthSecurity`], DES challenge-response) directly.

mod none;
mod registry;
mod vnc_auth;

pub use none::{NONE_ID, NoneSecurity};
pub use registry::SecurityRegistry;
pub use vnc_auth::{
    VNC_AUTH_ID, VncAuthSecurity, perform_vnc_auth, vnc_auth_key, vnc_auth_response,
};

/// A negotiable RFB security type (RFC 6143 section 7.2.1, extended by the
/// community rfbproto registry for values like VeNCrypt).
///
/// Implementations describe only *metadata* the handshake core and session
/// state need: identity, a display name, and whether the type leaves the
/// session without transport confidentiality. The security-specific
/// authentication exchange itself (e.g. VNC auth's DES challenge-response)
/// happens separately, in code specific to that type, once the handshake
/// has selected it - see [`perform_vnc_auth`] for this item's own example.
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
}
