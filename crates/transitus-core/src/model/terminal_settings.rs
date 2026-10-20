use serde::{Deserialize, Serialize};

use crate::model::inherit::v1_wire;
use crate::model::{ColorProfileId, HighlightProfileId, KeepaliveProfileId, ProfileChoice};
use crate::tab_title::TabTitle;

/// Whether a session writes its transcript to a log file. File format: the variants serialize as
/// lowercase names.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[cfg_attr(feature = "jsonschema", derive(schemars::JsonSchema))]
#[serde(rename_all = "lowercase")]
pub enum SessionLogging {
    /// Follow the app-wide logging setting.
    #[default]
    Inherit,
    /// Never log this session.
    Off,
    /// Always log this session.
    On,
}

/// Per-session choices. The profiles, logging and input choices apply to SSH, Telnet and serial
/// sessions; the tab title applies to every protocol. Every choice inherits while unset: a
/// `None` profile means "use the default profile", [`SessionLogging::Inherit`] and an
/// inheriting [`TabTitle`] mean "use the app setting", and a `None` input choice the app's.
#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
#[cfg_attr(feature = "jsonschema", derive(schemars::JsonSchema))]
#[serde(default)]
pub struct TerminalSettings {
    #[serde(serialize_with = "v1_wire::profile")]
    pub color_profile: Option<ProfileChoice<ColorProfileId>>,
    #[serde(serialize_with = "v1_wire::profile")]
    pub highlight_profile: Option<ProfileChoice<HighlightProfileId>>,
    #[serde(serialize_with = "v1_wire::profile")]
    pub keepalive_profile: Option<ProfileChoice<KeepaliveProfileId>>,
    pub logging: SessionLogging,
    /// Copy a selection to the clipboard as soon as it is made.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub copy_on_select: Option<bool>,
    /// Ask before pasting text that contains a line break.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub confirm_multiline_paste: Option<bool>,
    /// On a full-screen program without mouse reporting, the wheel sends cursor up/down keys.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub alternate_scroll: Option<bool>,
    /// What the tab shows; nothing is stored while it follows the app setting.
    #[serde(skip_serializing_if = "TabTitle::is_default")]
    pub tab_title: TabTitle,
}
