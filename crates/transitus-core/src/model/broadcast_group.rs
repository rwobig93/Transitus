use serde::{Deserialize, Serialize};

use crate::model::{id_type, session::SessionId};

id_type!(BroadcastGroupId, "Unique id of a [`BroadcastGroup`].");

/// A named group of sessions that receive broadcast input together,
/// consumed by the send panel.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct BroadcastGroup {
    pub id: BroadcastGroupId,
    pub name: String,
    pub session_ids: Vec<SessionId>,
    pub schema_version: u32,
}

impl BroadcastGroup {
    /// Current schema version for [`BroadcastGroup`], consumed by storage
    /// migrations.
    pub const SCHEMA_VERSION: u32 = 1;
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn round_trips_through_json() {
        let original = BroadcastGroup {
            id: BroadcastGroupId::random(),
            name: "Core switches".into(),
            session_ids: vec![SessionId::random(), SessionId::random()],
            schema_version: BroadcastGroup::SCHEMA_VERSION,
        };

        let json = serde_json::to_string(&original).expect("serialize");
        let reconstructed: BroadcastGroup = serde_json::from_str(&json).expect("deserialize");

        assert_eq!(original, reconstructed);
    }
}
