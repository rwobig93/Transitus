use serde::de::Error as _;
use serde::{Deserialize, Deserializer, Serialize};

use crate::button_bar::{ButtonAction, HookArgs};
use crate::model::id_type;

id_type!(ButtonBarId, "Unique id of a [`ButtonBar`].");

/// A single button: a label and what clicking it does (6-2). Strings are parsed when the bar
/// is saved or loaded, see [`crate::button_bar`].
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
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
    /// A `RunScriptHook` button shows the script's parameter form when pressed, with `hook_args`
    /// filled in, instead of running at once. Refused on a `SendString` button.
    #[serde(default, skip_serializing_if = "is_false")]
    pub hook_ask: bool,
}

fn is_false(value: &bool) -> bool {
    !*value
}

impl Button {
    /// Whether the fields fit together: only a script button can ask for values.
    pub fn check(&self) -> Result<(), &'static str> {
        match (&self.action, self.hook_ask) {
            (ButtonAction::SendString(_), true) => {
                Err("hook_ask is only for a button that runs a script")
            }
            _ => Ok(()),
        }
    }
}

impl<'de> Deserialize<'de> for Button {
    /// Reads the fields, then refuses a button whose fields do not fit together.
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        #[derive(Deserialize)]
        struct Fields {
            label: String,
            action: ButtonAction,
            #[serde(default)]
            hook_args: HookArgs,
            #[serde(default)]
            hook_ask: bool,
        }
        let Fields {
            label,
            action,
            hook_args,
            hook_ask,
        } = Fields::deserialize(deserializer)?;
        let button = Self {
            label,
            action,
            hook_args,
            hook_ask,
        };
        button.check().map_err(D::Error::custom)?;
        Ok(button)
    }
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
                    hook_ask: false,
                },
                Button {
                    label: "Show version".into(),
                    action: send("show version\\r"),
                    hook_args: Default::default(),
                    hook_ask: false,
                },
            ],
            schema_version: ButtonBar::SCHEMA_VERSION,
        };

        let json = serde_json::to_string(&original).expect("serialize");
        let reconstructed: ButtonBar = serde_json::from_str(&json).expect("deserialize");

        assert_eq!(original, reconstructed);
    }
}
