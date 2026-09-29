use serde::{Deserialize, Serialize};

use crate::model::id_type;

id_type!(SshConfigProfileId, "Unique id of a [`SshConfigProfile`].");

/// Ordered SSH algorithm preferences (KEX, host key, cipher, MAC). Order
/// matters - it is the negotiation preference list. Enforcement lands in
/// 5-1/5-3; this only models the data.
///
/// `allow_legacy` is the per-profile legacy-algorithm opt-in from
/// `security.md` section 3: legacy algorithms are never enabled silently,
/// only via this explicit, persistently-warned flag.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct SshConfigProfile {
    pub id: SshConfigProfileId,
    pub name: String,
    pub kex: Vec<String>,
    pub host_key_algorithms: Vec<String>,
    pub ciphers: Vec<String>,
    pub macs: Vec<String>,
    pub compression: bool,
    pub allow_legacy: bool,
    pub schema_version: u32,
}

impl SshConfigProfile {
    /// Current schema version for [`SshConfigProfile`], consumed by storage
    /// migrations (2-2).
    pub const SCHEMA_VERSION: u32 = 1;
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn round_trips_through_toml() {
        let original = SshConfigProfile {
            id: SshConfigProfileId::random(),
            name: "Modern".into(),
            kex: vec!["curve25519-sha256".into()],
            host_key_algorithms: vec!["ssh-ed25519".into()],
            ciphers: vec!["chacha20-poly1305@openssh.com".into()],
            macs: vec!["hmac-sha2-256-etm@openssh.com".into()],
            compression: false,
            allow_legacy: false,
            schema_version: SshConfigProfile::SCHEMA_VERSION,
        };

        let toml = toml::to_string(&original).expect("serialize");
        let reconstructed: SshConfigProfile = toml::from_str(&toml).expect("deserialize");

        assert_eq!(original, reconstructed);
    }
}
