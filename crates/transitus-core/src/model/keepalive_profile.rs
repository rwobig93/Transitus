use std::time::Duration;

use serde::{Deserialize, Serialize};

use crate::button_bar::KeyToken;
use crate::model::id_type;

id_type!(KeepaliveProfileId, "Unique id of a [`KeepaliveProfile`].");

/// The payload sent by a [`CustomKeepalive`]: either literal text/command
/// bytes, or a named key sequence (for example `["Enter"]`).
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub enum KeepaliveSequence {
    Text(String),
    Keys(Vec<String>),
}

/// A key name that is neither a [`KeyToken`] name nor a single character.
#[derive(Clone, Debug, PartialEq, Eq, thiserror::Error)]
#[error("unknown key `{0}`")]
pub struct KeyNameError(pub String);

impl KeepaliveSequence {
    /// The bytes to write. A key is named as in a button bar `{key:...}` token, or is a single
    /// literal character.
    pub fn to_bytes(&self) -> Result<Vec<u8>, KeyNameError> {
        match self {
            Self::Text(text) => Ok(text.clone().into_bytes()),
            Self::Keys(keys) => {
                let mut bytes = Vec::new();
                for name in keys {
                    bytes.extend(Self::key_bytes(name)?);
                }
                Ok(bytes)
            }
        }
    }

    fn key_bytes(name: &str) -> Result<Vec<u8>, KeyNameError> {
        if let Some(key) = KeyToken::parse(name) {
            return Ok(key.bytes());
        }
        let mut chars = name.chars();
        match (chars.next(), chars.next()) {
            (Some(ch), None) if !ch.is_whitespace() => Ok(ch.to_string().into_bytes()),
            _ => Err(KeyNameError(name.to_owned())),
        }
    }
}

/// Sends `payload` on `interval` once the connection has been idle for
/// `idle_threshold`, consumed by the transport keepalive handling.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[cfg_attr(feature = "jsonschema", derive(schemars::JsonSchema))]
pub struct CustomKeepalive {
    /// One key naming the kind: `Text` with the text to send, or `Keys` with a list of key names.
    #[cfg_attr(feature = "jsonschema", schemars(schema_with = "payload_schema"))]
    pub payload: KeepaliveSequence,
    pub interval: Duration,
    pub idle_threshold: Duration,
}

/// `KeepaliveSequence` as the JSON schema subset the API typings support: a one-entry object.
#[cfg(feature = "jsonschema")]
fn payload_schema(_: &mut schemars::SchemaGenerator) -> schemars::Schema {
    schemars::json_schema!({
        "type": "object",
        "additionalProperties": {
            "anyOf": [
                { "type": "string" },
                { "type": "array", "items": { "type": "string" } }
            ]
        }
    })
}

/// Keepalive behavior for a session's transport: protocol-level keepalive
/// (for example SSH `SSH_MSG_IGNORE`), TCP-level keepalive, and/or a custom
/// key/command sent on an idle interval.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[cfg_attr(feature = "jsonschema", derive(schemars::JsonSchema))]
pub struct KeepaliveProfile {
    pub id: KeepaliveProfileId,
    pub name: String,
    pub protocol_keepalive: Option<Duration>,
    /// Unanswered protocol probes in a row after which the session ends; `0` never ends it and
    /// none follows the Settings value ([`Self::miss_limit`]).
    pub protocol_keepalive_count_max: Option<u32>,
    pub tcp_keepalive: Option<Duration>,
    pub custom: Option<CustomKeepalive>,
    pub schema_version: u32,
}

impl KeepaliveProfile {
    /// Current schema version for [`KeepaliveProfile`], consumed by storage
    /// migrations.
    pub const SCHEMA_VERSION: u32 = 1;

    /// Unanswered protocol probes in a row after which the session ends: this profile's own limit,
    /// else `settings_default`; `0` never ends it.
    pub fn miss_limit(&self, settings_default: u32) -> u32 {
        self.protocol_keepalive_count_max
            .unwrap_or(settings_default)
    }

    /// This profile with its limit settled: the one it sets, else `settings_default`.
    pub fn with_miss_limit_default(mut self, settings_default: u32) -> Self {
        self.protocol_keepalive_count_max = Some(self.miss_limit(settings_default));
        self
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn round_trips_through_json() {
        let original = KeepaliveProfile {
            id: KeepaliveProfileId::random(),
            name: "Default".into(),
            protocol_keepalive: Some(Duration::from_secs(30)),
            protocol_keepalive_count_max: Some(3),
            tcp_keepalive: Some(Duration::from_secs(60)),
            custom: Some(CustomKeepalive {
                payload: KeepaliveSequence::Keys(vec!["Enter".into()]),
                interval: Duration::from_secs(300),
                idle_threshold: Duration::from_secs(120),
            }),
            schema_version: KeepaliveProfile::SCHEMA_VERSION,
        };

        let json = serde_json::to_string(&original).expect("serialize");
        let reconstructed: KeepaliveProfile = serde_json::from_str(&json).expect("deserialize");

        assert_eq!(original, reconstructed);
    }

    #[test]
    fn the_profiles_miss_limit_wins_over_the_settings_default() {
        let profile = |limit| KeepaliveProfile {
            protocol_keepalive_count_max: limit,
            id: KeepaliveProfileId::random(),
            name: "p".into(),
            protocol_keepalive: None,
            tcp_keepalive: None,
            custom: None,
            schema_version: KeepaliveProfile::SCHEMA_VERSION,
        };

        assert_eq!(profile(Some(5)).miss_limit(3), 5, "the profile wins");
        assert_eq!(
            profile(Some(0)).miss_limit(3),
            0,
            "0 never ends, even over 3"
        );
        assert_eq!(profile(None).miss_limit(3), 3, "unset follows Settings");
        assert_eq!(profile(None).miss_limit(0), 0, "Settings 0 never ends");
        assert_eq!(
            profile(None)
                .with_miss_limit_default(3)
                .protocol_keepalive_count_max,
            Some(3)
        );
        assert_eq!(
            profile(Some(9))
                .with_miss_limit_default(3)
                .protocol_keepalive_count_max,
            Some(9)
        );
    }

    #[test]
    fn every_button_bar_key_name_encodes_the_same_bytes() {
        let names = KeyToken::NAMED.iter().chain(&KeyToken::ALIASES);
        for (name, key) in names {
            let keys = KeepaliveSequence::Keys(vec![(*name).to_owned()]);
            assert_eq!(keys.to_bytes(), Ok(key.bytes()), "{name}");
        }
        let keys = KeepaliveSequence::Keys(vec!["Ctrl+C".into(), "F5".into(), "x".into()]);
        assert_eq!(keys.to_bytes(), Ok(b"\x03\x1b[15~x".to_vec()));
    }

    #[test]
    fn text_is_sent_verbatim_and_unknown_keys_are_named() {
        assert_eq!(
            KeepaliveSequence::Text("a b".into()).to_bytes(),
            Ok(b"a b".to_vec())
        );
        for bad in ["Hyper", "", " ", "ctrl+1", "f13"] {
            let keys = KeepaliveSequence::Keys(vec!["enter".into(), bad.into()]);
            assert_eq!(keys.to_bytes(), Err(KeyNameError(bad.into())), "{bad:?}");
        }
    }
}
