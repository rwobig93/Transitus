use std::time::Duration;

use serde::{Deserialize, Serialize};

use crate::model::id_type;

id_type!(KeepaliveProfileId, "Unique id of a [`KeepaliveProfile`].");

/// The payload sent by a [`CustomKeepalive`]: either literal text/command
/// bytes, or a named key sequence (for example `["Enter"]`).
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub enum KeepaliveSequence {
    Text(String),
    Keys(Vec<String>),
}

/// Sends `payload` on `interval` once the connection has been idle for
/// `idle_threshold`, consumed by 2-6's transport keepalive handling.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct CustomKeepalive {
    pub payload: KeepaliveSequence,
    pub interval: Duration,
    pub idle_threshold: Duration,
}

/// Keepalive behavior for a session's transport: protocol-level keepalive
/// (for example SSH `SSH_MSG_IGNORE`), TCP-level keepalive, and/or a custom
/// key/command sent on an idle interval.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct KeepaliveProfile {
    pub id: KeepaliveProfileId,
    pub name: String,
    pub protocol_keepalive: Option<Duration>,
    pub protocol_keepalive_count_max: Option<u32>,
    pub tcp_keepalive: Option<Duration>,
    pub custom: Option<CustomKeepalive>,
    pub schema_version: u32,
}

impl KeepaliveProfile {
    /// Current schema version for [`KeepaliveProfile`], consumed by storage
    /// migrations (2-2).
    pub const SCHEMA_VERSION: u32 = 1;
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
}
