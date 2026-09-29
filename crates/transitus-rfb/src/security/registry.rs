use std::collections::BTreeMap;
use std::sync::Arc;

use super::{NoneSecurity, SecurityType, VncAuthSecurity};

/// The set of security types a client is willing to negotiate.
///
/// This is the extension point 7-8 uses to add VeNCrypt, Tight, RA2/RA2ne
/// and Apple ARD: build a [`SecurityRegistry`], [`SecurityRegistry::register`]
/// the new types, and hand the registry to [`crate::handshake::Handshake`]
/// (via [`crate::client::RfbClient::with_security_registry`]) - none of that
/// touches this crate's handshake state machine.
#[derive(Clone, Default)]
pub struct SecurityRegistry {
    types: BTreeMap<u8, Arc<dyn SecurityType>>,
}

impl SecurityRegistry {
    /// An empty registry with no security types supported.
    pub fn new() -> Self {
        Self::default()
    }

    /// A registry containing only the security types this item implements
    /// directly: `None` (1) and VNC Authentication (2).
    pub fn with_baseline() -> Self {
        let mut registry = Self::new();
        registry
            .register(Arc::new(NoneSecurity))
            .register(Arc::new(VncAuthSecurity));
        registry
    }

    /// Registers a security type, overwriting any previous registration for
    /// the same id.
    pub fn register(&mut self, security_type: Arc<dyn SecurityType>) -> &mut Self {
        self.types.insert(security_type.id(), security_type);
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

    /// Picks the highest-id (most preferred - this registry's policy is to
    /// prefer the numerically highest, generally the strongest/most recent,
    /// mutually supported type) security type present in both `offered` and
    /// this registry. Returns `None` when there is no overlap; the caller
    /// (the handshake state machine) turns that into
    /// [`crate::error::RfbError::NoCommonSecurityType`].
    pub fn choose(&self, offered: &[u8]) -> Option<u8> {
        offered
            .iter()
            .copied()
            .filter(|id| self.types.contains_key(id))
            .max()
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
    fn choose_prefers_the_highest_mutually_supported_id() {
        let registry = SecurityRegistry::with_baseline();
        assert_eq!(registry.choose(&[1, 2]), Some(2));
        assert_eq!(registry.choose(&[1]), Some(1));
    }

    #[test]
    fn choose_returns_none_when_there_is_no_overlap() {
        let registry = SecurityRegistry::with_baseline();
        assert_eq!(registry.choose(&[16, 19, 30]), None);
    }
}
