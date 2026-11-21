use std::collections::BTreeMap;
use std::sync::Arc;

use super::{
    ArdSecurity, MsLogonIiSecurity, NoneSecurity, Ra2Security, Ra2Variant, SecurityType,
    TightSecurity, VencryptSecurity, VncAuthSecurity,
};

/// The set of security types a client is willing to negotiate.
///
/// Build a [`SecurityRegistry`], [`SecurityRegistry::register`] the types, and hand it to
/// [`crate::security::SecurityNegotiator::with_registry`] (or, for the baseline types only,
/// [`crate::client::RfbClient::with_security_registry`]) - none of that touches this crate's
/// handshake state machine.
#[derive(Clone, Default)]
pub struct SecurityRegistry {
    types: BTreeMap<u8, Arc<dyn SecurityType>>,
}

impl SecurityRegistry {
    /// An empty registry with no security types supported.
    pub fn new() -> Self {
        Self::default()
    }

    /// A registry containing only the security types VNC authentication implements
    /// directly: `None` (1) and VNC Authentication (2).
    pub fn with_baseline() -> Self {
        let mut registry = Self::new();
        registry
            .register(Arc::new(NoneSecurity))
            .register(Arc::new(VncAuthSecurity));
        registry
    }

    /// Every implemented type: the baseline plus Tight, VeNCrypt, RA2/RA2ne (128 and 256)
    /// Apple ARD and UltraVNC MS-Logon II.
    pub fn with_extended() -> Self {
        let mut registry = Self::with_baseline();
        registry
            .register(Arc::new(TightSecurity))
            .register(Arc::new(VencryptSecurity))
            .register(Arc::new(ArdSecurity))
            .register(Arc::new(MsLogonIiSecurity));
        for variant in Ra2Variant::ALL {
            registry.register(Arc::new(Ra2Security(variant)));
        }
        registry
    }

    /// Registers a security type, overwriting any previous registration for
    /// the same id.
    pub fn register(&mut self, security_type: Arc<dyn SecurityType>) -> &mut Self {
        self.types.insert(security_type.id(), security_type);
        self
    }

    /// Removes a security type, if registered.
    pub fn remove(&mut self, id: u8) -> &mut Self {
        self.types.remove(&id);
        self
    }

    /// Looks up a registered security type by its wire id.
    pub fn get(&self, id: u8) -> Option<&Arc<dyn SecurityType>> {
        self.types.get(&id)
    }

    /// Whether a security type id is registered.
    pub fn contains(&self, id: u8) -> bool {
        self.types.contains_key(&id)
    }

    /// The registered types that check the server's identity before credentials cross
    /// ([`SecurityType::authenticates_server`]).
    pub fn authenticating(&self) -> Self {
        let mut registry = self.clone();
        registry
            .types
            .retain(|_, security_type| security_type.authenticates_server());
        registry
    }

    /// Picks the most preferred security type present in both `offered` and this registry:
    /// highest [`SecurityType::preference`], ties broken by the higher id. Returns `None` when
    /// there is no overlap; the handshake state machine turns that into
    /// [`crate::error::RfbError::NoCommonSecurityType`].
    pub fn choose(&self, offered: &[u8]) -> Option<u8> {
        offered
            .iter()
            .filter_map(|id| self.types.get(id))
            .max_by_key(|security_type| (security_type.preference(), security_type.id()))
            .map(|security_type| security_type.id())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn baseline_registry_supports_none_and_vnc_auth_only() {
        let registry = SecurityRegistry::with_baseline();
        assert!(registry.contains(1));
        assert!(registry.contains(2));
        assert!(!registry.contains(19));
    }

    #[test]
    fn choose_prefers_the_highest_ranked_mutually_supported_type() {
        let registry = SecurityRegistry::with_baseline();
        assert_eq!(registry.choose(&[1, 2]), Some(2));
        assert_eq!(registry.choose(&[1]), Some(1));
    }

    #[test]
    fn choose_returns_none_when_there_is_no_overlap() {
        let registry = SecurityRegistry::with_baseline();
        assert_eq!(registry.choose(&[16, 19, 30]), None);
    }

    #[test]
    fn extended_registry_prefers_encryption_and_never_prefers_legacy_types() {
        let registry = SecurityRegistry::with_extended();
        for id in [1, 2, 5, 6, 16, 19, 30, 113, 129, 130] {
            assert!(registry.contains(id), "{id}");
        }
        // VeNCrypt beats everything, even ids that are numerically higher.
        assert_eq!(registry.choose(&[1, 2, 5, 16, 19, 30, 129]), Some(19));
        // Session-encrypting RA2 beats credentials-only RA2ne and ARD.
        assert_eq!(registry.choose(&[6, 5, 30]), Some(5));
        assert_eq!(registry.choose(&[5, 129]), Some(129));
        // ARD (type 30) ranks above plain VNC auth and Tight, below RA2ne.
        assert_eq!(registry.choose(&[2, 16, 30]), Some(30));
        assert_eq!(registry.choose(&[6, 30]), Some(6));
        // Tight adds nothing over VNC auth, so plain VNC auth wins; Tight beats None.
        assert_eq!(registry.choose(&[16, 2]), Some(2));
        assert_eq!(registry.choose(&[1, 16]), Some(16));
        // MS-Logon II ranks above plain VNC auth and below ARD; the unknown RA2r (13) is never
        // chosen.
        assert_eq!(registry.choose(&[2, 113]), Some(113));
        assert_eq!(registry.choose(&[30, 113]), Some(30));
        assert_eq!(registry.choose(&[13]), None);
    }

    #[test]
    fn only_vencrypt_and_ra2_authenticate_the_server() {
        let registry = SecurityRegistry::with_extended().authenticating();
        for id in [19, 5, 6, 129, 130] {
            assert!(registry.contains(id), "{id}");
        }
        for id in [1, 2, 16, 30, 113] {
            assert!(!registry.contains(id), "{id}");
        }
        assert_eq!(registry.choose(&[1, 2, 30, 113]), None);
    }
}
