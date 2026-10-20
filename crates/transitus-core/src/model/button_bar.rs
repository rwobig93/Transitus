use serde::{Deserialize, Serialize};

use crate::button_bar::{ButtonAction, HookArgs};
use crate::model::id_type;

id_type!(ButtonBarId, "Unique id of a [`ButtonBar`].");

/// A single button: a label and what clicking it does (6-2). Strings are parsed when the bar
/// is saved or loaded, see [`crate::button_bar`].
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "jsonschema", derive(schemars::JsonSchema))]
pub struct Button {
    pub label: String,
    /// One key naming what a click does: `SendString` with the text to send (escapes, `{key:..}`,
    /// `{delay:..}` and variables as in a button bar) or `RunScriptHook` with a script hook name.
    #[cfg_attr(feature = "jsonschema", schemars(schema_with = "action_schema"))]
    pub action: ButtonAction,
    /// Fixed `name=value` arguments a `RunScriptHook` button gives its script as `args`, as
    /// `["mode=quick"]`; at most 8, names unique, no credential-like names, values literal.
    #[serde(default, skip_serializing_if = "HookArgs::is_empty")]
    #[cfg_attr(feature = "jsonschema", schemars(with = "Vec<String>"))]
    pub hook_args: HookArgs,
}

/// `ButtonAction` as the JSON schema subset the API typings support: a one-entry object.
#[cfg(feature = "jsonschema")]
fn action_schema(_: &mut schemars::SchemaGenerator) -> schemars::Schema {
    schemars::json_schema!({
        "type": "object",
        "additionalProperties": { "type": "string" }
    })
}

/// A named, ordered set of buttons.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[cfg_attr(feature = "jsonschema", derive(schemars::JsonSchema))]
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
                    hook_args: Default::default(),
                },
                Button {
                    label: "Show version".into(),
                    action: send("show version\\r"),
                    hook_args: Default::default(),
                },
            ],
            schema_version: ButtonBar::SCHEMA_VERSION,
        };

        let json = serde_json::to_string(&original).expect("serialize");
        let reconstructed: ButtonBar = serde_json::from_str(&json).expect("deserialize");

        assert_eq!(original, reconstructed);
    }
}
