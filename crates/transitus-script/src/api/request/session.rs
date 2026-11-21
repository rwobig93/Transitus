use schemars::JsonSchema;
use serde::{Deserialize, Serialize};
use transitus_core::model::{
    FolderId, ProtocolConfig, ProtocolProfileId, SessionAccent, SessionId,
};

use crate::api::model::{FolderIdSchema, ProfileIdSchema, Session, SessionIdSchema};

#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct ListSessionsRequest {
    /// Only the sessions directly in this folder; all sessions when absent.
    #[serde(default)]
    #[schemars(with = "Option<FolderIdSchema>")]
    pub folder: Option<FolderId>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct SessionRequest {
    #[schemars(with = "SessionIdSchema")]
    pub id: SessionId,
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct CreateSessionRequest {
    pub name: String,
    /// The folder to save the session in; top level when absent.
    #[serde(default)]
    #[schemars(with = "Option<FolderIdSchema>")]
    pub folder: Option<FolderId>,
    #[serde(default)]
    pub tags: Vec<String>,
    pub protocol: ProtocolConfig,
    /// One line summarising the session; line breaks are replaced by spaces when saved.
    #[serde(default)]
    pub description: String,
    /// Free-form notes; may span several lines.
    #[serde(default)]
    pub notes: String,
    /// The protocol profile of the session's protocol to inherit from; the default profile of
    /// that protocol when absent.
    #[serde(default)]
    #[schemars(with = "Option<ProfileIdSchema>")]
    pub protocol_profile: Option<ProtocolProfileId>,
    /// The color marking the session's tabs and row in the session tree: `red`, `orange`,
    /// `yellow`, `green`, `teal`, `blue`, `purple`, `pink`, `gray` or a custom `#rrggbb` color;
    /// none when absent.
    #[serde(default)]
    pub accent: Option<SessionAccent>,
    /// True to keep scripts, the command line and the API from reading the text of the
    /// session's tabs; scripts may read when absent.
    #[serde(default)]
    pub scripts_read_blocked: bool,
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct UpdateSessionRequest {
    /// The full session as it should be stored; `id` names the session to replace. A missing
    /// `scripts_read_blocked` keeps what is stored.
    pub session: Session,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct MoveSessionRequest {
    #[schemars(with = "SessionIdSchema")]
    pub id: SessionId,
    /// The folder to move the session to; top level when absent.
    #[serde(default)]
    #[schemars(with = "Option<FolderIdSchema>")]
    pub folder: Option<FolderId>,
}
