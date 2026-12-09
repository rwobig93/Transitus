//! The data types of the automation API. Entities are views over the domain model
//! ([`transitus_core::model`]) converted without loss, never a second copy of state: what the
//! API writes is exactly what the GUI reads from the same store.

use std::borrow::Cow;
use std::fmt;

use schemars::{JsonSchema, Schema, SchemaGenerator, json_schema};
use serde::{Deserialize, Serialize};
use transitus_core::broadcast::{self, SendTarget};
use transitus_core::logging::Secret;
use transitus_core::model::{
    self as domain, BroadcastGroupId, ButtonBarId, CredentialRef, FolderId, ProfileProtocol,
    ProtocolConfig, ProtocolProfileId, ScriptSecretName, ScriptSecretValueRule, SessionAccent,
    SessionId, TerminalSettings,
};
use uuid::Uuid;

use super::error::ApiError;
use super::ui::SecretValue;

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
    /// The protocol profile the session inherits from, of the session's protocol (a
    /// `protocol_<name>` profile, built-in or stored); null inherits from the default profile of
    /// that protocol.
    #[serde(default)]
    #[schemars(with = "Option<ProfileIdSchema>")]
    pub protocol_profile: Option<ProtocolProfileId>,
    /// True when the session does not let scripts, the command line or the API read its tabs'
    /// text: `tabs.read_screen`, `read_scrollback`, `read_text`, `wait_for` and `run_command`
    /// fail with `permission_denied`. Left out while scripts may read. On `sessions.update`,
    /// absent keeps what is stored; `false` lifts the block and needs an attended run.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub scripts_read_blocked: Option<bool>,
    /// The color marking the session's tabs and row in the session tree: `red`, `orange`,
    /// `yellow`, `green`, `teal`, `blue`, `purple`, `pink` or `gray`, or a custom `#rrggbb`
    /// color. Left out while the session has none. On `sessions.update`, absent clears it like every other field.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub accent: Option<SessionAccent>,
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
            terminal: TerminalSettings {
                scripts_read_blocked: self.scripts_read_blocked == Some(true),
                ..TerminalSettings::default()
            },
            order: None,
            description: String::new(),
            notes: self.notes,
            protocol_profile: self.protocol_profile,
            accent: self.accent,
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
            protocol_profile: session.protocol_profile,
            accent: session.accent,
            scripts_read_blocked: session.terminal.scripts_read_blocked.then_some(true),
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

/// The profile types: the ones a session can refer to, button bars and the protocol profiles.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum ProfileKind {
    Color,
    Highlight,
    Keepalive,
    KeyMapping,
    SshConfig,
    ButtonBar,
    /// The settings of SSH terminal sessions.
    ProtocolSsh,
    /// The settings of SFTP file sessions.
    ProtocolSftp,
    /// The settings of SCP file sessions.
    ProtocolScp,
    /// The settings of Telnet sessions.
    ProtocolTelnet,
    /// The settings of serial sessions.
    ProtocolSerial,
    /// The settings of RDP sessions.
    ProtocolRdp,
    /// The settings of VNC sessions.
    ProtocolVnc,
    /// The settings of FTP and FTPS sessions.
    ProtocolFtp,
    /// The settings of local shell sessions.
    ProtocolLocalShell,
}

impl ProfileKind {
    /// The name on the wire.
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Color => "color",
            Self::Highlight => "highlight",
            Self::Keepalive => "keepalive",
            Self::KeyMapping => "key_mapping",
            Self::SshConfig => "ssh_config",
            Self::ButtonBar => "button_bar",
            Self::ProtocolSsh => "protocol_ssh",
            Self::ProtocolSftp => "protocol_sftp",
            Self::ProtocolScp => "protocol_scp",
            Self::ProtocolTelnet => "protocol_telnet",
            Self::ProtocolSerial => "protocol_serial",
            Self::ProtocolRdp => "protocol_rdp",
            Self::ProtocolVnc => "protocol_vnc",
            Self::ProtocolFtp => "protocol_ftp",
            Self::ProtocolLocalShell => "protocol_local_shell",
        }
    }

    /// The protocol profile kind of `protocol`.
    pub fn of_protocol(protocol: ProfileProtocol) -> Self {
        match protocol {
            ProfileProtocol::Ssh => Self::ProtocolSsh,
            ProfileProtocol::Sftp => Self::ProtocolSftp,
            ProfileProtocol::Scp => Self::ProtocolScp,
            ProfileProtocol::Telnet => Self::ProtocolTelnet,
            ProfileProtocol::Serial => Self::ProtocolSerial,
            ProfileProtocol::Rdp => Self::ProtocolRdp,
            ProfileProtocol::Vnc => Self::ProtocolVnc,
            ProfileProtocol::Ftp => Self::ProtocolFtp,
            ProfileProtocol::LocalShell => Self::ProtocolLocalShell,
        }
    }
}

/// A whole profile exactly as it is stored, tagged by `kind`. `id` and `schema_version` are
/// set by the API when a profile is written: whatever a caller sends for them is ignored.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize, JsonSchema)]
#[serde(tag = "kind", rename_all = "snake_case")]
#[allow(
    clippy::large_enum_variant,
    reason = "one value per API call; boxing would change the generated schema and typings"
)]
pub enum Profile {
    Color(domain::ColorProfile),
    Highlight(domain::HighlightProfile),
    Keepalive(domain::KeepaliveProfile),
    KeyMapping(domain::KeyMappingProfile),
    SshConfig(domain::SshConfigProfile),
    ButtonBar(domain::ButtonBar),
    ProtocolSsh(domain::SshProtocolProfile),
    ProtocolSftp(domain::SftpProtocolProfile),
    ProtocolScp(domain::ScpProtocolProfile),
    ProtocolTelnet(domain::TelnetProtocolProfile),
    ProtocolSerial(domain::SerialProtocolProfile),
    ProtocolRdp(domain::RdpProtocolProfile),
    ProtocolVnc(domain::VncProtocolProfile),
    ProtocolFtp(domain::FtpProtocolProfile),
    ProtocolLocalShell(domain::LocalShellProtocolProfile),
}

impl Profile {
    pub fn kind(&self) -> ProfileKind {
        match self {
            Self::Color(_) => ProfileKind::Color,
            Self::Highlight(_) => ProfileKind::Highlight,
            Self::Keepalive(_) => ProfileKind::Keepalive,
            Self::KeyMapping(_) => ProfileKind::KeyMapping,
            Self::SshConfig(_) => ProfileKind::SshConfig,
            Self::ButtonBar(_) => ProfileKind::ButtonBar,
            Self::ProtocolSsh(_) => ProfileKind::ProtocolSsh,
            Self::ProtocolSftp(_) => ProfileKind::ProtocolSftp,
            Self::ProtocolScp(_) => ProfileKind::ProtocolScp,
            Self::ProtocolTelnet(_) => ProfileKind::ProtocolTelnet,
            Self::ProtocolSerial(_) => ProfileKind::ProtocolSerial,
            Self::ProtocolRdp(_) => ProfileKind::ProtocolRdp,
            Self::ProtocolVnc(_) => ProfileKind::ProtocolVnc,
            Self::ProtocolFtp(_) => ProfileKind::ProtocolFtp,
            Self::ProtocolLocalShell(_) => ProfileKind::ProtocolLocalShell,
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
                "key_mapping",
                domain::KeyMappingProfile::json_schema(generator),
            ),
            (
                "ssh_config",
                domain::SshConfigProfile::json_schema(generator),
            ),
            ("button_bar", domain::ButtonBar::json_schema(generator)),
            (
                "protocol_ssh",
                domain::SshProtocolProfile::json_schema(generator),
            ),
            (
                "protocol_sftp",
                domain::SftpProtocolProfile::json_schema(generator),
            ),
            (
                "protocol_scp",
                domain::ScpProtocolProfile::json_schema(generator),
            ),
            (
                "protocol_telnet",
                domain::TelnetProtocolProfile::json_schema(generator),
            ),
            (
                "protocol_serial",
                domain::SerialProtocolProfile::json_schema(generator),
            ),
            (
                "protocol_rdp",
                domain::RdpProtocolProfile::json_schema(generator),
            ),
            (
                "protocol_vnc",
                domain::VncProtocolProfile::json_schema(generator),
            ),
            (
                "protocol_ftp",
                domain::FtpProtocolProfile::json_schema(generator),
            ),
            (
                "protocol_local_shell",
                domain::LocalShellProtocolProfile::json_schema(generator),
            ),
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
    /// Ships with the app and is read-only; left out when false.
    #[serde(default, skip_serializing_if = "is_false")]
    pub builtin: bool,
    /// Provided by the administrator's policy and read-only; left out when false.
    #[serde(default, skip_serializing_if = "is_false")]
    pub managed: bool,
}

/// A vault entry by id, with the stored user name for the entries a script's manifest lists. It
/// has no secret field: reading a secret is a separate, capability-gated call that no request
/// reaches.
// That call is `Api::resolve_secret`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct VaultRef {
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

/// The vault entry labels to look up with `vault.find`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct FindVaultRequest {
    /// Labels to look up, each 1 to 128 characters without control characters; matched exactly
    /// and case-sensitively after trimming.
    #[schemars(length(min = 1, max = 256))]
    pub labels: Vec<String>,
}

impl FindVaultRequest {
    /// The most labels one call looks up.
    pub const MAX_LABELS: usize = 256;
    /// The longest label, as the vault limits an entry label.
    pub const MAX_LABEL_CHARS: usize = 128;

    /// The labels trimmed, in order, or why the request is refused.
    pub fn checked(self) -> Result<Vec<String>, ApiError> {
        if !(1..=Self::MAX_LABELS).contains(&self.labels.len()) {
            return Err(ApiError::invalid(format!(
                "labels must hold between 1 and {} entries",
                Self::MAX_LABELS
            )));
        }
        self.labels
            .iter()
            .map(|label| {
                let label = label.trim();
                if label.is_empty() {
                    Err(ApiError::invalid("a label is empty"))
                } else if label.chars().count() > Self::MAX_LABEL_CHARS {
                    Err(ApiError::invalid(format!(
                        "a label is longer than {} characters",
                        Self::MAX_LABEL_CHARS
                    )))
                } else if label.chars().any(char::is_control) {
                    Err(ApiError::invalid("a label has a control character"))
                } else {
                    Ok(label.to_owned())
                }
            })
            .collect()
    }
}

/// Why a label of `vault.find` has no id.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum VaultMatchReason {
    /// No vault entry has the label.
    Missing,
    /// Several vault entries have the label, so none is picked.
    Ambiguous,
    /// The vault has not been unlocked since the app started (or there is none), so no label
    /// is known.
    Unavailable,
}

/// The answer to one label of `vault.find`: the id of the one entry with that label, or why
/// there is none. Never a username, a secret or a label that was not asked for.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct VaultMatch {
    /// The label as asked, trimmed.
    pub label: String,
    /// The entry with the label; null unless exactly one entry has it.
    pub id: Option<CredentialRef>,
    /// Why `id` is null; left out when it is set.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reason: Option<VaultMatchReason>,
}

impl VaultMatch {
    pub fn found(label: String, id: CredentialRef) -> Self {
        Self {
            label,
            id: Some(id),
            reason: None,
        }
    }

    pub fn unmatched(label: String, reason: VaultMatchReason) -> Self {
        Self {
            label,
            id: None,
            reason: Some(reason),
        }
    }

    pub fn unavailable(label: String) -> Self {
        Self::unmatched(label, VaultMatchReason::Unavailable)
    }
}

/// The result of `vault.find`: one match per asked label, in the order asked.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct VaultMatches {
    pub matches: Vec<VaultMatch>,
}

/// The vault entry `vault.set_tags` tags and its new tags.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct SetVaultTagsRequest {
    /// The entry, by the id `vault.list` or `vault.find` returned.
    pub id: CredentialRef,
    /// The entry's tags, replacing the ones it has: 1 to 32 distinct tags, each trimmed, 1 to
    /// 256 characters without commas or control characters, the rules of the session editor.
    /// Case matters; an exact repeat is dropped. `vault.clear_tags` removes them all.
    #[schemars(length(min = 1))]
    pub tags: Vec<String>,
}

impl SetVaultTagsRequest {
    /// The tags trimmed, without repeats and sorted as the entry stores them, or why they are
    /// refused. An empty list is refused so a script that computed no tags does not clear an
    /// entry by accident.
    pub fn checked(self) -> Result<(CredentialRef, Vec<String>), ApiError> {
        if self.tags.is_empty() {
            return Err(ApiError::invalid(
                "tags is empty; vault.clear_tags removes an entry's tags",
            ));
        }
        let tags = domain::Tags::normalize(&self.tags)
            .map_err(|err| ApiError::invalid(err.to_string()))?;
        Ok((self.id, tags))
    }
}

/// One vault entry by id.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct VaultEntryRequest {
    /// The entry, by the id `vault.list` or `vault.find` returned.
    pub id: CredentialRef,
}

/// The result of `vault.set_tags` and `vault.clear_tags`: the entry and the tags it has now.
/// Never a secret, a label or a user name.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct VaultTags {
    pub id: CredentialRef,
    /// As stored: trimmed, without repeats and sorted; empty after `vault.clear_tags`.
    pub tags: Vec<String>,
}

/// The value of a script secret on its way between the vault and a script: 1 to 4096 bytes of
/// UTF-8 without NUL, as given ([`ScriptSecretValueRule`]). Clones share one copy, wiped when
/// the last is dropped; `Debug` never shows it. It serializes as the plain string, since the
/// script it is for reads it; the run's [`crate::host::RunSecrets`] watch every value a run
/// reads or writes, so its reports and output show `<secret>` instead.
#[derive(Clone, PartialEq, Eq)]
pub struct ScriptSecretValue(SecretValue);

impl ScriptSecretValue {
    /// `value` when it follows [`ScriptSecretValueRule`]; the error never repeats it.
    pub fn new(value: Secret<String>) -> Result<Self, ApiError> {
        ScriptSecretValueRule::check(value.expose_secret())
            .map_err(|err| ApiError::invalid(err.to_string()))?;
        Ok(Self(SecretValue::new(value)))
    }

    /// A value the vault returned, which it checked when it was stored.
    pub(crate) fn stored(value: Secret<String>) -> Self {
        Self(SecretValue::new(value))
    }

    pub fn expose_secret(&self) -> &str {
        self.0.expose_secret()
    }

    /// A copy for the vault to store.
    pub fn to_secret(&self) -> Secret<String> {
        Secret::new(self.expose_secret().to_owned())
    }

    /// The shared copy, for the run's secrets to watch.
    pub(crate) fn shared(&self) -> &SecretValue {
        &self.0
    }
}

impl fmt::Debug for ScriptSecretValue {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("ScriptSecretValue(<secret>)")
    }
}

impl Serialize for ScriptSecretValue {
    fn serialize<S: serde::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.serialize_str(self.expose_secret())
    }
}

impl<'de> Deserialize<'de> for ScriptSecretValue {
    fn deserialize<D: serde::Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let value = Secret::new(String::deserialize(deserializer)?);
        Self::new(value).map_err(|err| serde::de::Error::custom(err.message))
    }
}

impl JsonSchema for ScriptSecretValue {
    fn schema_name() -> Cow<'static, str> {
        "ScriptSecretValue".into()
    }

    fn json_schema(_: &mut SchemaGenerator) -> Schema {
        json_schema!({
            "description": "Value of a script secret: 1 to 4096 bytes of UTF-8 without NUL, taken as given.",
            "type": "string"
        })
    }
}

/// The script secret `secrets.get` reads.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct GetScriptSecretRequest {
    /// The script secret's name, exactly as the script's manifest lists it under `secrets`.
    pub name: ScriptSecretName,
}

/// The script secret `secrets.set` creates or replaces, and its new value.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct SetScriptSecretRequest {
    /// The script secret's name, exactly as the script's manifest lists it under `secrets`.
    pub name: ScriptSecretName,
    pub value: ScriptSecretValue,
}

/// The result of `secrets.get`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct ScriptSecretAnswer {
    pub value: ScriptSecretValue,
}

/// The result of `secrets.set`.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct ScriptSecretSaved {
    /// True when the call created the secret, false when it replaced its value.
    pub created: bool,
}

/// What an open tab shows.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum TabKind {
    /// SSH, Telnet, serial or local shell terminal.
    Terminal,
    /// RDP or VNC desktop; read, wait-for and run-command do not apply, and text send works on
    /// VNC tabs only.
    RemoteDisplay,
    /// SFTP, SCP or FTP file manager; text send, read, wait-for and run-command do not apply.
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
    /// Whether the tab is a local shell on this computer; left out when false. Typing into it or
    /// running a command in it needs the `tabs:local` scope.
    #[serde(default, skip_serializing_if = "is_false")]
    pub local_shell: bool,
}

fn is_false(value: &bool) -> bool {
    !*value
}

/// What the API knows of the run making a call: the tab it is bound to and how it may act.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct RunInfo {
    /// The tab the run is bound to; null when it holds `tabs:any`, was started without a tab,
    /// or is not a script run.
    pub tab: Option<TabId>,
    /// Whether the run may act on every tab.
    pub any_tab: bool,
    /// Whether a user can answer a dialog.
    pub attended: bool,
    /// The run's name, such as the script's file name; null when unknown.
    pub label: Option<String>,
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

/// How `tabs.run_command` ran a command.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum CommandMode {
    /// On its own SSH exec channel beside the tab's shell: separate output streams and an exit
    /// status, but not the shell's directory, environment or sudo state.
    Exec,
    /// Typed into the tab's terminal, as a user would; the one terminal stream is `stdout`.
    Shell,
}

impl CommandMode {
    /// The name on the wire.
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Exec => "exec",
            Self::Shell => "shell",
        }
    }
}

/// What told `tabs.run_command` that the command had finished.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum CompletedBy {
    /// Exec mode: the command exited.
    Exit,
    /// Shell mode: the status line printed after the command.
    Marker,
    /// Shell mode: the prompt came back.
    Prompt,
    /// Shell mode: the tab printed nothing for `idle_ms`.
    Idle,
}

/// What a command run by `tabs.run_command` printed. In shell mode `stdout` is the one terminal
/// stream and `stderr` is empty.
// `Debug` shows the sizes of the output, never the text.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct CommandOutput {
    pub mode: CommandMode,
    pub stdout: String,
    pub stderr: String,
    /// The exit status: set in exec mode when the command exited with one, and in shell mode
    /// only when the marker ended the command.
    pub exit_status: Option<i32>,
    /// Exec mode: the name of the signal that ended the command, such as `TERM`.
    pub signal: Option<String>,
    /// Output beyond `max_output_bytes` was dropped.
    pub truncated: bool,
    pub completed_by: CompletedBy,
}

impl fmt::Debug for CommandOutput {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("CommandOutput")
            .field("mode", &self.mode)
            .field("stdout_bytes", &self.stdout.len())
            .field("stderr_bytes", &self.stderr.len())
            .field("exit_status", &self.exit_status)
            .field("signal", &self.signal)
            .field("truncated", &self.truncated)
            .field("completed_by", &self.completed_by)
            .finish()
    }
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
    /// The form of this target, which the host resolves against what is open.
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

/// What sending text or keys to one tab left out.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct SendResult {
    /// How many characters were not typed because the VNC desktop has no key for them; always
    /// 0 for a terminal tab, which takes every byte.
    pub skipped: u32,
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
            accent: None,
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
    fn both_command_output_shapes_round_trip_and_debug_hides_the_text() {
        let exec = serde_json::json!({
            "mode": "exec", "stdout": "Cisco IOS", "stderr": "warn", "exit_status": 0,
            "signal": null, "truncated": false, "completed_by": "exit"
        });
        let shell = serde_json::json!({
            "mode": "shell", "stdout": "up 3 days", "stderr": "", "exit_status": null,
            "signal": null, "truncated": true, "completed_by": "prompt"
        });

        for wire in [exec, shell] {
            let output: CommandOutput = serde_json::from_value(wire.clone()).expect("parse");
            assert_eq!(serde_json::to_value(&output).expect("serialize"), wire);
            let debug = format!("{output:?}");
            let stdout = wire["stdout"].as_str().expect("stdout");
            assert!(!debug.contains(stdout), "{debug}");
            assert!(debug.contains(&format!("stdout_bytes: {}", stdout.len())));
        }
        let marker: CommandOutput = serde_json::from_value(serde_json::json!({
            "mode": "shell", "stdout": "", "stderr": "", "exit_status": 2, "signal": null,
            "truncated": false, "completed_by": "marker"
        }))
        .expect("marker");
        assert_eq!(
            (marker.mode, marker.completed_by, marker.exit_status),
            (CommandMode::Shell, CompletedBy::Marker, Some(2))
        );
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
