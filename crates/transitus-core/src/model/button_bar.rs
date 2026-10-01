use serde::{Deserialize, Serialize};

use crate::button_bar::ButtonAction;
use crate::model::id_type;

id_type!(ButtonBarId, "Unique id of a [`ButtonBar`].");

/// A single button: a label and what clicking it does (6-2). Strings are parsed when the bar
/// is saved or loaded, see [`crate::button_bar`].
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Button {
    pub label: String,
    pub action: ButtonAction,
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
    /// migrations (2-2). Version 2 (6-2) replaced a button's `action_template` string with a
    /// typed `action`; nothing wrote version 1 files.
    pub const SCHEMA_VERSION: u32 = 2;
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::button_bar::EscapedString;

    fn send(text: &str) -> ButtonAction {
        ButtonAction::SendString(EscapedString::parse(text).expect("parses"))
    }

    #[test]
    fn round_trips_through_json() {
        let original = ButtonBar {
            id: ButtonBarId::random(),
            name: "Diagnostics".into(),
            buttons: vec![
                Button {
                    label: "Ping".into(),
                    action: send("ping {host}\\r"),
                },
                Button {
                    label: "Show version".into(),
                    action: send("show version\\r"),
                },
            ],
            schema_version: ButtonBar::SCHEMA_VERSION,
        };

        let json = serde_json::to_string(&original).expect("serialize");
        let reconstructed: ButtonBar = serde_json::from_str(&json).expect("deserialize");

        assert_eq!(original, reconstructed);
    }
}
