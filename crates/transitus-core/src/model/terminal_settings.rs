use serde::{Deserialize, Serialize};

use crate::model::{ColorProfileId, HighlightProfileId, KeepaliveProfileId};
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

/// Per-session choices. The profiles and logging apply to SSH, Telnet and serial sessions; the
/// tab title applies to every protocol. A `None` profile means "use the default profile";
/// [`SessionLogging::Inherit`] and an inheriting [`TabTitle`] mean "use the app setting".
#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
#[cfg_attr(feature = "jsonschema", derive(schemars::JsonSchema))]
#[serde(default)]
pub struct TerminalSettings {
    pub color_profile: Option<ColorProfileId>,
    pub highlight_profile: Option<HighlightProfileId>,
    pub keepalive_profile: Option<KeepaliveProfileId>,
    pub logging: SessionLogging,
    /// What the tab shows; nothing is stored while it follows the app setting.
    #[serde(skip_serializing_if = "TabTitle::is_default")]
    pub tab_title: TabTitle,
}
