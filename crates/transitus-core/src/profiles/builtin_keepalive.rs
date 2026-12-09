//! The built-in keepalive profiles: ordinary [`KeepaliveProfile`] values that ship inside the
//! program. Each has a pinned UUIDv5 id (namespace URL, name `urn:transitus:keepalive:<slug>`),
//! is defined in code and is never written to the data folder.

use std::sync::OnceLock;
use std::time::Duration;

use uuid::Uuid;

use crate::model::{CustomKeepalive, KeepaliveProfile, KeepaliveProfileId, KeepaliveSequence};

/// A row of the registry: a slug that is kept for good, the name shown for it and its pinned id.
struct Entry {
    slug: &'static str,
    name: &'static str,
    id: &'static str,
    custom: fn() -> CustomKeepalive,
}

impl Entry {
    #[expect(
        clippy::expect_used,
        reason = "registry ids are pinned literals covered by the registry tests"
    )]
    fn id(&self) -> KeepaliveProfileId {
        KeepaliveProfileId(Uuid::parse_str(self.id).expect("registry ids are valid UUIDs"))
    }

    fn profile(&self) -> KeepaliveProfile {
        KeepaliveProfile {
            id: self.id(),
            name: self.name.to_owned(),
            protocol_keepalive: None,
            protocol_keepalive_count_max: None,
            tcp_keepalive: None,
            custom: Some((self.custom)()),
            schema_version: KeepaliveProfile::SCHEMA_VERSION,
        }
    }
}

/// Network equipment that drops an idle login: Ctrl+E (ENQ, 0x05) is ignored by the common CLIs
/// and resets their idle timer.
fn network_gear() -> CustomKeepalive {
    CustomKeepalive {
        payload: KeepaliveSequence::Keys(vec!["Ctrl+E".into()]),
        interval: Duration::from_secs(250),
        idle_threshold: Duration::from_secs(250),
    }
}

const REGISTRY: [Entry; 1] = [Entry {
    slug: "network-gear",
    name: "Network Gear",
    id: "1a2f48e5-2b4f-52fe-bc66-b30acfdf46ea",
    custom: network_gear,
}];

/// The built-in profiles, in registry order.
pub fn all() -> &'static [KeepaliveProfile] {
    static PROFILES: OnceLock<Vec<KeepaliveProfile>> = OnceLock::new();
    PROFILES.get_or_init(|| REGISTRY.iter().map(Entry::profile).collect())
}

/// The built-in profile with `id`.
pub fn get(id: KeepaliveProfileId) -> Option<&'static KeepaliveProfile> {
    all().iter().find(|profile| profile.id == id)
}

/// Whether `id` belongs to a built-in profile.
pub fn is_builtin(id: KeepaliveProfileId) -> bool {
    get(id).is_some()
}

/// The pinned id of the built-in `slug`.
pub fn id_of(slug: &str) -> Option<KeepaliveProfileId> {
    REGISTRY
        .iter()
        .find(|entry| entry.slug == slug)
        .map(Entry::id)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::profiles::ProfileValidator;

    #[test]
    fn network_gear_has_its_pinned_version_5_id() {
        let id = id_of("network-gear").expect("registered");
        assert_eq!(id.0.to_string(), "1a2f48e5-2b4f-52fe-bc66-b30acfdf46ea");
        assert_eq!(id.0.get_version_num(), 5);
        assert!(is_builtin(id));
        assert!(!is_builtin(KeepaliveProfileId::random()));
        assert_eq!(id_of("nope"), None);
    }

    #[test]
    fn network_gear_sends_ctrl_e_after_250_seconds_idle_then_every_250() {
        let profile = get(id_of("network-gear").unwrap()).unwrap();
        assert_eq!(profile.name, "Network Gear");
        assert!(profile.name.chars().count() <= crate::profiles::MAX_NAME_CHARS);
        let custom = profile.custom.as_ref().expect("custom keepalive");
        assert_eq!(custom.payload.to_bytes().unwrap(), [0x05]);
        assert_eq!(custom.interval, Duration::from_secs(250));
        assert_eq!(custom.idle_threshold, Duration::from_secs(250));
        assert_eq!(profile.protocol_keepalive, None);
        assert_eq!(profile.tcp_keepalive, None);
    }

    #[test]
    fn built_in_profiles_pass_the_keepalive_validation() {
        for profile in all() {
            assert_eq!(
                crate::profiles::validate::KeepaliveValidator.validate(profile),
                Ok(()),
                "{}",
                profile.name
            );
        }
    }
}
