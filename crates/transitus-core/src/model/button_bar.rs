use serde::{Deserialize, Serialize};

use crate::model::id_type;

id_type!(ButtonBarId, "Unique id of a [`ButtonBar`].");

/// A single button. `action_template` supports `{variable}` placeholders
/// (for example `ping {host}`); substitution itself is implemented by 6-2 -
/// this only models the template string.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct Button {
    pub label: String,
    pub action_template: String,
}

/// A named, ordered set of buttons.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct ButtonBar {
    pub id: ButtonBarId,
    pub name: String,
    pub buttons: Vec<Button>,
    pub schema_version: u32,
}

impl ButtonBar {
    /// Current schema version for [`ButtonBar`], consumed by storage
    /// migrations (2-2).
    pub const SCHEMA_VERSION: u32 = 1;
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn round_trips_through_json() {
        let original = ButtonBar {
            id: ButtonBarId::random(),
            name: "Diagnostics".into(),
            buttons: vec![
                Button {
                    label: "Ping".into(),
                    action_template: "ping {host}\n".into(),
                },
                Button {
                    label: "Show version".into(),
                    action_template: "show version\n".into(),
                },
            ],
            schema_version: ButtonBar::SCHEMA_VERSION,
        };

        let json = serde_json::to_string(&original).expect("serialize");
        let reconstructed: ButtonBar = serde_json::from_str(&json).expect("deserialize");

        assert_eq!(original, reconstructed);
    }
}
