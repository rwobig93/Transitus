use schemars::JsonSchema;
use serde::{Deserialize, Serialize};
use transitus_core::model::FolderId;

use crate::api::model::FolderIdSchema;

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct FolderRequest {
    #[schemars(with = "FolderIdSchema")]
    pub id: FolderId,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct CreateFolderRequest {
    pub name: String,
    /// The parent folder; top level when absent.
    #[serde(default)]
    #[schemars(with = "Option<FolderIdSchema>")]
    pub parent: Option<FolderId>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct RenameFolderRequest {
    #[schemars(with = "FolderIdSchema")]
    pub id: FolderId,
    pub name: String,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct MoveFolderRequest {
    #[schemars(with = "FolderIdSchema")]
    pub id: FolderId,
    /// The new parent folder; top level when absent.
    #[serde(default)]
    #[schemars(with = "Option<FolderIdSchema>")]
    pub parent: Option<FolderId>,
}
