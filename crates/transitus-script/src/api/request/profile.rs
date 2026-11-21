use schemars::JsonSchema;
use serde::{Deserialize, Serialize};
use uuid::Uuid;

use crate::api::model::{NewProfile, Profile, ProfileIdSchema, ProfileKind};

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct ListProfilesRequest {
    pub kind: ProfileKind,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct GetDefaultProfileRequest {
    pub kind: ProfileKind,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct ProfileRequest {
    pub kind: ProfileKind,
    #[schemars(with = "ProfileIdSchema")]
    pub id: Uuid,
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct CreateProfileRequest {
    pub kind: ProfileKind,
    /// The profile to store, of the same `kind`; it gets a new id and the current schema version,
    /// so `id` and `schema_version` may be left out and are ignored when sent.
    pub profile: NewProfile,
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct UpdateProfileRequest {
    pub kind: ProfileKind,
    #[schemars(with = "ProfileIdSchema")]
    pub id: Uuid,
    /// The full profile as it should be stored, of the same `kind`; `id` above names the
    /// profile to replace, so the one inside is ignored.
    pub profile: Profile,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct DeleteProfileRequest {
    pub kind: ProfileKind,
    #[schemars(with = "ProfileIdSchema")]
    pub id: Uuid,
    /// While saved sessions use the profile: the profile of the same kind they use instead.
    #[serde(default)]
    #[schemars(with = "Option<ProfileIdSchema>")]
    pub replacement: Option<Uuid>,
    /// While saved sessions use the profile: have them use the default instead.
    #[serde(default)]
    pub use_default: bool,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct SetDefaultProfileRequest {
    pub kind: ProfileKind,
    /// The new default; there is none when absent.
    #[serde(default)]
    #[schemars(with = "Option<ProfileIdSchema>")]
    pub id: Option<Uuid>,
}
