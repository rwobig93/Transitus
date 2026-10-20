//! The data types of the automation API. Entities are views over 2-1's domain model
//! ([`transitus_core::model`]) converted without loss, never a second copy of state: what the
//! API writes is exactly what the GUI reads from the same store.

use std::borrow::Cow;

use schemars::{JsonSchema, Schema, SchemaGenerator, json_schema};
use serde::{Deserialize, Serialize};
use transitus_core::broadcast::{self, SendTarget};
use transitus_core::model::{
    self as domain, BroadcastGroupId, ButtonBarId, CredentialRef, FolderId, ProtocolConfig,
    SessionId, TerminalSettings,
};
use uuid::Uuid;

/// Gives a core id newtype its own named schema (a UUID string), so typings say `SessionId`
/// rather than a bare string.
macro_rules! uuid_schema {
    ($marker:ident, $name:literal, $doc:literal) => {
        pub(crate) struct $marker;

        impl JsonSchema for $marker {
            fn schema_name() -> Cow<'static, str> {
                $name.into()
            }

            fn json_schema(_: &mut SchemaGenerator) -> Schema {
                json_schema!({ "description": $doc, "type": "string", "format": "uuid" })
            }
        }
    };
}

uuid_schema!(SessionIdSchema, "SessionId", "Id of a saved session.");
uuid_schema!(FolderIdSchema, "FolderId", "Id of a session folder.");
uuid_schema!(ProfileIdSchema, "ProfileId", "Id of a profile of any kind.");
uuid_schema!(ButtonBarIdSchema, "ButtonBarId", "Id of a button bar.");
uuid_schema!(
    GroupIdSchema,
    "BroadcastGroupId",
    "Id of a saved broadcast group."
);
uuid_schema!(
    VaultIdSchema,
    "VaultId",
    "Id of a vault entry; never the secret itself."
);

/// Identifies an open tab for its lifetime; not stable across restarts (use the session id).
#[derive(
    Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize, JsonSchema,
)]
pub struct TabId(pub u64);

/// A saved session.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize, JsonSchema)]
pub struct Session {
    #[schemars(with = "SessionIdSchema")]
    pub id: SessionId,
    pub name: String,
    /// The folder holding the session; null at the top level.
    #[serde(default)]
    #[schemars(with = "Option<FolderIdSchema>")]
    pub folder: Option<FolderId>,
    pub tags: Vec<String>,
    /// The settings of the session's protocol, tagged by `protocol`; stored exactly as the GUI
    /// reads them.
    pub protocol: ProtocolConfig,
    /// One line summarising the session; line breaks are replaced by spaces when saved.
    #[serde(default)]
    pub description: String,
    /// Free-form notes; may span several lines.
    #[serde(default)]
    pub notes: String,
}

impl Session {
    /// The stored form, at the current schema version.
    pub fn into_domain(self) -> domain::Session {
        let mut session = domain::Session {
            id: self.id,
            name: self.name,
            folder: self.folder,
            tags: self.tags,
            protocol: self.protocol,
            schema_version: domain::Session::SCHEMA_VERSION,
            terminal: TerminalSettings::default(),
            order: None,
            description: String::new(),
            notes: self.notes,
            protocol_profile: None,
        };
        session.set_description(&self.description);
        session
    }
}

impl From<domain::Session> for Session {
    fn from(session: domain::Session) -> Self {
        Self {
            id: session.id,
            name: session.name,
            folder: session.folder,
            tags: session.tags,
            protocol: session.protocol,
            description: session.description,
            notes: session.notes,
        }
    }
}

/// A folder of the session tree; `parent` is null at the top level.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct Folder {
    #[schemars(with = "FolderIdSchema")]
    pub id: FolderId,
    pub name: String,
    #[schemars(with = "Option<FolderIdSchema>")]
    pub parent: Option<FolderId>,
}

impl From<domain::Folder> for Folder {
    fn from(folder: domain::Folder) -> Self {
        Self {
            id: folder.id,
            name: folder.name,
            parent: folder.parent,
        }
    }
}

/// The profile types: the ones a session can refer to, and button bars.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum ProfileKind {
    Color,
    Highlight,
    Keepalive,
    SshConfig,
    ButtonBar,
}

impl ProfileKind {
    /// The name on the wire.
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Color => "color",
            Self::Highlight => "highlight",
            Self::Keepalive => "keepalive",
            Self::SshConfig => "ssh_config",
            Self::ButtonBar => "button_bar",
        }
    }
}

/// A whole profile exactly as it is stored, tagged by `kind`. `id` and `schema_version` are
/// set by the API when a profile is written: whatever a caller sends for them is ignored.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize, JsonSchema)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum Profile {
    Color(domain::ColorProfile),
    Highlight(domain::HighlightProfile),
    Keepalive(domain::KeepaliveProfile),
    SshConfig(domain::SshConfigProfile),
    ButtonBar(domain::ButtonBar),
}

impl Profile {
    pub fn kind(&self) -> ProfileKind {
        match self {
            Self::Color(_) => ProfileKind::Color,
            Self::Highlight(_) => ProfileKind::Highlight,
            Self::Keepalive(_) => ProfileKind::Keepalive,
            Self::SshConfig(_) => ProfileKind::SshConfig,
            Self::ButtonBar(_) => ProfileKind::ButtonBar,
        }
    }
}

/// A profile to create: a [`Profile`] whose `id` and `schema_version` may be left out, as the
/// API sets both anyway. A caller that sends them still gets the profile stored; they are ignored.
#[derive(Clone, Debug, PartialEq)]
pub struct NewProfile(pub Profile);

impl NewProfile {
    /// The kinds in the order [`Profile`] lists them, with the schema of each one's struct.
    fn variants(generator: &mut SchemaGenerator) -> Vec<(&'static str, Schema)> {
        vec![
            ("color", domain::ColorProfile::json_schema(generator)),
            (
                "highlight",
                domain::HighlightProfile::json_schema(generator),
            ),
            (
                "keepalive",
                domain::KeepaliveProfile::json_schema(generator),
            ),
            (
                "ssh_config",
                domain::SshConfigProfile::json_schema(generator),
            ),
            ("button_bar", domain::ButtonBar::json_schema(generator)),
        ]
    }
}

impl JsonSchema for NewProfile {
    fn schema_name() -> Cow<'static, str> {
        "NewProfile".into()
    }

    fn json_schema(generator: &mut SchemaGenerator) -> Schema {
        let variants: Vec<serde_json::Value> = Self::variants(generator)
            .into_iter()
            .map(|(kind, schema)| {
                let mut variant = schema.to_value();
                if let Some(object) = variant.as_object_mut() {
                    object.remove("description");
                    if let Some(properties) =
                        object.get_mut("properties").and_then(|v| v.as_object_mut())
                    {
                        properties.insert(
                            "kind".into(),
                            serde_json::json!({ "const": kind, "type": "string" }),
                        );
                    }
                    if let Some(required) =
                        object.get_mut("required").and_then(|v| v.as_array_mut())
                    {
                        required.retain(|name| name != "id" && name != "schema_version");
                        required.insert(0, "kind".into());
                    }
                }
                variant
            })
            .collect();
        json_schema!({
            "description": "A profile to create, tagged by `kind`. `id` and `schema_version` may be left out; the API sets both, and whatever a caller sends for them is ignored.",
            "oneOf": variants,
        })
    }
}

impl Serialize for NewProfile {
    fn serialize<S: serde::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        self.0.serialize(serializer)
    }
}

impl<'de> Deserialize<'de> for NewProfile {
    fn deserialize<D: serde::Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let mut value = serde_json::Value::deserialize(deserializer)?;
        if let Some(object) = value.as_object_mut() {
            object
                .entry("id")
                .or_insert_with(|| Uuid::nil().to_string().into());
            object.entry("schema_version").or_insert(0.into());
        }
        Profile::deserialize(value)
            .map(Self)
            .map_err(serde::de::Error::custom)
    }
}

/// What deleting a profile did to the sessions that used it.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct ProfileDeleted {
    /// How many sessions were pointed at the replacement (or at the default) first.
    pub reassigned: u32,
}

/// A profile by id and name, enough to point a session at it.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct ProfileSummary {
    #[schemars(with = "ProfileIdSchema")]
    pub id: Uuid,
    pub name: String,
}

/// A vault entry by id, with the stored user name for the entries a script's manifest lists. It
/// has no secret field: reading a secret is a separate, capability-gated call that no request
/// reaches.
// That call is `Api::resolve_secret`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct VaultRef {
    #[schemars(with = "VaultIdSchema")]
    pub id: CredentialRef,
    /// Set only for ids in the run's manifest `vault` list while the vault is unlocked.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub username: Option<String>,
}

impl VaultRef {
    /// An entry known by id only.
    pub fn bare(id: CredentialRef) -> Self {
        Self { id, username: None }
    }
}

/// What an open tab shows.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum TabKind {
    /// SSH, Telnet or serial terminal.
    Terminal,
    /// RDP or VNC desktop; read and wait-for do not apply, and text send works on VNC tabs only.
    RemoteDisplay,
    /// SFTP, SCP or FTP file manager; text send, read and wait-for do not apply.
    Files,
}

/// The connection state of a tab, as the GUI shows it.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(tag = "state", rename_all = "snake_case")]
pub enum TabState {
    Connecting,
    Connected,
    Reconnecting,
    Disconnected { reason: String },
}

/// An open tab.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct TabInfo {
    pub id: TabId,
    /// The saved session the tab was opened from; null for a quick connect.
    #[schemars(with = "Option<SessionIdSchema>")]
    pub session: Option<SessionId>,
    pub title: String,
    pub kind: TabKind,
    pub state: TabState,
}

/// The visible screen of a terminal tab as text, one string per row.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct ScreenText {
    pub lines: Vec<String>,
    pub cursor_row: u32,
    pub cursor_column: u32,
}

/// The text a wait-for matched.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct WaitMatch {
    pub text: String,
}

/// The line terminator a broadcast line ends with.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "lowercase")]
pub enum LineEnding {
    Cr,
    Lf,
    CrLf,
}

impl From<LineEnding> for broadcast::LineEnding {
    fn from(ending: LineEnding) -> Self {
        match ending {
            LineEnding::Cr => Self::Cr,
            LineEnding::Lf => Self::Lf,
            LineEnding::CrLf => Self::CrLf,
        }
    }
}

/// Which tabs a broadcast goes to.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum BroadcastTarget {
    /// The active tab of the focused tile.
    CurrentTab,
    /// Every session tab of the focused window.
    AllTabsInWindow,
    /// The tab showing in each tile.
    AllTilesInView,
    /// These tabs.
    Tabs { tabs: Vec<TabId> },
    /// The tabs of a saved broadcast group's sessions.
    Group {
        #[schemars(with = "GroupIdSchema")]
        group: BroadcastGroupId,
    },
}

impl BroadcastTarget {
    /// 6-1's form of this target, which the host resolves against what is open.
    pub fn to_send_target(&self) -> SendTarget<TabId> {
        match self {
            Self::CurrentTab => SendTarget::CurrentTab,
            Self::AllTabsInWindow => SendTarget::AllTabsInWindow,
            Self::AllTilesInView => SendTarget::AllTilesInView,
            Self::Tabs { tabs } => SendTarget::Selected(tabs.clone()),
            Self::Group { group } => SendTarget::Group(*group),
        }
    }
}

/// The tabs a broadcast was written to.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct BroadcastResult {
    pub tabs: Vec<TabId>,
}

/// A button bar and its button labels, in order; a button is invoked by its index.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct ButtonBarSummary {
    #[schemars(with = "ButtonBarIdSchema")]
    pub id: ButtonBarId,
    pub name: String,
    pub buttons: Vec<String>,
}

impl From<&domain::ButtonBar> for ButtonBarSummary {
    fn from(bar: &domain::ButtonBar) -> Self {
        Self {
            id: bar.id,
            name: bar.name.clone(),
            buttons: bar.buttons.iter().map(|b| b.label.clone()).collect(),
        }
    }
}

/// A runtime change, delivered to every subscriber (scripts, RPC clients, the GUI). Events
/// carry ids, not contents: a subscriber reads what it needs.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(tag = "event", rename_all = "snake_case")]
pub enum Event {
    SessionCreated {
        #[schemars(with = "SessionIdSchema")]
        session: SessionId,
    },
    SessionUpdated {
        #[schemars(with = "SessionIdSchema")]
        session: SessionId,
    },
    SessionDeleted {
        #[schemars(with = "SessionIdSchema")]
        session: SessionId,
    },
    FolderCreated {
        #[schemars(with = "FolderIdSchema")]
        folder: FolderId,
    },
    FolderUpdated {
        #[schemars(with = "FolderIdSchema")]
        folder: FolderId,
    },
    FolderDeleted {
        #[schemars(with = "FolderIdSchema")]
        folder: FolderId,
    },
    /// A profile was created, changed or deleted.
    ProfileChanged {
        kind: ProfileKind,
        #[schemars(with = "ProfileIdSchema")]
        id: Uuid,
    },
    /// The default profile of a kind was set or cleared.
    ProfileDefaultChanged {
        kind: ProfileKind,
    },
    TabOpened {
        tab: TabInfo,
    },
    TabStateChanged {
        tab: TabId,
        state: TabState,
    },
    TabClosed {
        tab: TabId,
    },
}

#[cfg(test)]
mod tests {
    use transitus_core::model::{SshAuthMethod, SshSessionConfig, TransferMode};

    use super::*;

    pub(crate) fn ssh_session(folder: FolderId) -> domain::Session {
        domain::Session {
            id: SessionId::random(),
            name: "core-sw1".into(),
            folder: Some(folder),
            tags: vec!["lab".into()],
            protocol: ProtocolConfig::Ssh(SshSessionConfig {
                host: "10.0.0.1".into(),
                port: Some(22),
                auth_method: Some(SshAuthMethod::Password),
                algorithm_profile: None,
                credential: Some(CredentialRef::random().into()),
                proxy: None,
                transfer_mode: Some(TransferMode::Sftp),
                ..Default::default()
            }),
            schema_version: domain::Session::SCHEMA_VERSION,
            terminal: TerminalSettings::default(),
            order: None,
            description: "Core switch".into(),
            notes: "Rack 4\nvia the lab jump".into(),
            protocol_profile: None,
        }
    }

    #[test]
    fn a_session_converts_to_and_from_the_stored_form_without_loss() {
        let stored = ssh_session(FolderId::random());

        let back = Session::from(stored.clone()).into_domain();

        assert_eq!(back, stored);
    }

    #[test]
    fn a_vault_ref_without_a_user_name_serializes_to_its_id_and_nothing_else() {
        let vault_ref = VaultRef::bare(CredentialRef::random());

        let json = serde_json::to_value(&vault_ref).expect("serialize");
        let back: VaultRef = serde_json::from_value(json.clone()).expect("deserialize");

        assert_eq!(back, vault_ref);
        let keys: Vec<&String> = json.as_object().expect("object").keys().collect();
        assert_eq!(keys, ["id"]);
        assert_eq!(json["id"], vault_ref.id.0.to_string());
    }

    #[test]
    fn a_vault_ref_with_a_user_name_carries_it_and_nothing_secret() {
        let vault_ref = VaultRef {
            id: CredentialRef::random(),
            username: Some("admin".into()),
        };

        let json = serde_json::to_value(&vault_ref).expect("serialize");
        let back: VaultRef = serde_json::from_value(json.clone()).expect("deserialize");

        assert_eq!(back, vault_ref);
        let keys: Vec<&String> = json.as_object().expect("object").keys().collect();
        assert_eq!(keys, ["id", "username"]);
    }

    #[test]
    fn a_broadcast_target_maps_onto_6_1s_send_target() {
        let tabs = BroadcastTarget::Tabs {
            tabs: vec![TabId(3), TabId(5)],
        };

        assert_eq!(
            tabs.to_send_target(),
            SendTarget::Selected(vec![TabId(3), TabId(5)])
        );
        let wire: BroadcastTarget =
            serde_json::from_value(serde_json::json!({ "kind": "all_tiles_in_view" }))
                .expect("deserialize");
        assert_eq!(wire.to_send_target(), SendTarget::AllTilesInView);
    }
}
