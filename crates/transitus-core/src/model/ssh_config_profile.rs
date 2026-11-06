use serde::{Deserialize, Deserializer, Serialize};

use crate::model::id_type;

id_type!(SshConfigProfileId, "Unique id of a [`SshConfigProfile`].");

/// Ordered SSH algorithm preferences (KEX, host key, cipher, MAC, compression). Order
/// matters - it is the negotiation preference list. Enforcement lands in
/// the SSH client and the algorithm profile; this only models the data.
///
/// `allow_legacy` is the per-profile legacy-algorithm opt-in from
/// `security.md` section 3: legacy algorithms are never enabled silently,
/// only via this explicit, persistently-warned flag.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[cfg_attr(feature = "jsonschema", derive(schemars::JsonSchema))]
pub struct SshConfigProfile {
    pub id: SshConfigProfileId,
    pub name: String,
    pub kex: Vec<String>,
    pub host_key_algorithms: Vec<String>,
    pub ciphers: Vec<String>,
    pub macs: Vec<String>,
    /// Compression algorithm names in preference order; `none` is a valid entry. Profiles
    /// saved when this was an on/off flag load as the matching canonical list.
    #[serde(deserialize_with = "compression_list")]
    pub compression: Vec<String>,
    pub allow_legacy: bool,
    pub schema_version: u32,
}

impl SshConfigProfile {
    /// Current schema version for [`SshConfigProfile`], consumed by storage
    /// migrations.
    pub const SCHEMA_VERSION: u32 = 1;

    /// The canonical list for the old on/off setting: `zlib@openssh.com`, `zlib`, `none` when
    /// on, `none` alone when off.
    pub fn compression_for(enabled: bool) -> Vec<String> {
        let names: &[&str] = if enabled {
            &["zlib@openssh.com", "zlib", "none"]
        } else {
            &["none"]
        };
        names.iter().map(|name| (*name).to_owned()).collect()
    }

    /// Whether any compression algorithm other than `none` is listed.
    pub fn compression_enabled(&self) -> bool {
        self.compression.iter().any(|name| name != "none")
    }
}

/// Accepts the ordered name list, or the on/off flag older builds wrote.
fn compression_list<'de, D: Deserializer<'de>>(deserializer: D) -> Result<Vec<String>, D::Error> {
    #[derive(Deserialize)]
    #[serde(untagged)]
    enum Stored {
        Flag(bool),
        Names(Vec<String>),
    }
    Ok(match Stored::deserialize(deserializer)? {
        Stored::Flag(enabled) => SshConfigProfile::compression_for(enabled),
        Stored::Names(names) => names,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample() -> SshConfigProfile {
        SshConfigProfile {
            id: SshConfigProfileId::random(),
            name: "Modern".into(),
            kex: vec!["curve25519-sha256".into()],
            host_key_algorithms: vec!["ssh-ed25519".into()],
            ciphers: vec!["chacha20-poly1305@openssh.com".into()],
            macs: vec!["hmac-sha2-256-etm@openssh.com".into()],
            compression: SshConfigProfile::compression_for(false),
            allow_legacy: false,
            schema_version: SshConfigProfile::SCHEMA_VERSION,
        }
    }

    fn old_file(id: SshConfigProfileId, compression: &str) -> String {
        format!(
            "id = {}\nname = \"Old\"\nkex = [\"curve25519-sha256\"]\nhost_key_algorithms = [\"ssh-ed25519\"]\nciphers = [\"aes256-gcm@openssh.com\"]\nmacs = [\"hmac-sha2-256\"]\ncompression = {compression}\nallow_legacy = false\nschema_version = 1\n",
            serde_json::to_string(&id).expect("id"),
        )
    }

    #[test]
    fn round_trips_through_toml() {
        let original = sample();

        let toml = toml::to_string(&original).expect("serialize");
        let reconstructed: SshConfigProfile = toml::from_str(&toml).expect("deserialize");

        assert_eq!(original, reconstructed);
    }

    #[test]
    fn an_ordered_compression_list_round_trips_in_order() {
        let original = SshConfigProfile {
            compression: vec!["zlib".into(), "none".into(), "zlib@openssh.com".into()],
            ..sample()
        };
        let text = toml::to_string(&original).expect("serialize");
        assert!(text.contains("compression = ["), "{text}");
        let reconstructed: SshConfigProfile = toml::from_str(&text).expect("deserialize");
        assert_eq!(reconstructed.compression, original.compression);
    }

    #[test]
    fn a_profile_saved_with_a_compression_flag_loads_as_the_canonical_list() {
        let id = SshConfigProfileId::random();
        let on: SshConfigProfile = toml::from_str(&old_file(id, "true")).expect("old true");
        assert_eq!(on.compression, ["zlib@openssh.com", "zlib", "none"]);
        assert!(on.compression_enabled());
        let off: SshConfigProfile = toml::from_str(&old_file(id, "false")).expect("old false");
        assert_eq!(off.compression, ["none"]);
        assert!(!off.compression_enabled());
        assert_eq!(off.id, id);
        assert_eq!(off.ciphers, ["aes256-gcm@openssh.com"]);
        // Saving writes the list, never the flag.
        let text = toml::to_string(&on).expect("serialize");
        assert_eq!(toml::from_str::<SshConfigProfile>(&text).expect("new"), on);
        assert!(!text.contains("compression = true"), "{text}");
    }

    #[test]
    fn the_flag_also_loads_from_json() {
        let json = serde_json::json!({
            "id": SshConfigProfileId::random(),
            "name": "Old",
            "kex": [], "host_key_algorithms": [], "ciphers": [], "macs": [],
            "compression": true, "allow_legacy": false, "schema_version": 1,
        });
        let profile: SshConfigProfile = serde_json::from_value(json).expect("old json");
        assert_eq!(profile.compression, SshConfigProfile::compression_for(true));
    }
}
