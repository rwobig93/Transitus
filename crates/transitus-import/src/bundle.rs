use std::collections::{HashMap, HashSet};
use std::fmt;

use serde::{Deserialize, Serialize};
use transitus_core::button_bar::{BarAssignments, ButtonAction};
use transitus_core::model::{
    AlgorithmChoice, BroadcastGroup, ButtonBar, ButtonBarId, ColorProfile, ColorProfileId,
    CredentialChoice, CredentialRef, Folder, FtpProtocolProfile, GatewayCredential,
    HighlightProfile, HighlightProfileId, KeepaliveProfile, KeepaliveProfileId, KeyMappingProfile,
    KeyMappingProfileId, LocalShellProtocolProfile, PortForwardSpec, ProfileChoice,
    ProfileProtocol, ProtocolConfig, ProtocolProfileId, ProxyChoice, ProxyRef, RdpDriveShare,
    RdpProtocolProfile, RdpShare, ScpProtocolProfile, ScriptIdentity, SerialProtocolProfile,
    Session, SessionId, SftpProtocolProfile, SshConfigProfile, SshConfigProfileId,
    SshProtocolProfile, TelnetProtocolProfile, VncProtocolProfile,
};
use transitus_core::profiles::ProfileKind;
use transitus_core::profiles::protocol::ProtocolDefaults;
use transitus_core::storage::{Loaded, StoredEntity, TypedStore};
use transitus_vault::{EntryKind, MAX_ALLOWED_SCRIPTS, VaultEntry};
use uuid::Uuid;

use crate::error::{ImportError, Result};
use crate::external::{PortableLink, PortableSource};
use crate::file::is_network_path;
use crate::importer::UnmappedField;
use crate::protocol::{ProfileLinks, clear_forward_credentials, protocol_kinds};
use crate::scripts::PortableScripts;
use crate::settings::PortableSettings;
use crate::stores::Stores;

/// Upper bound on items of one kind in a bundle, checked before any storage access.
pub const MAX_ITEMS_PER_KIND: usize = 100_000;

/// Appended to the name of an item imported under [`crate::ConflictResolution::Rename`].
pub const RENAMED_SUFFIX: &str = " (imported)";

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum ItemKind {
    Folder,
    Session,
    ColorProfile,
    HighlightProfile,
    KeepaliveProfile,
    KeyMappingProfile,
    SshConfigProfile,
    ProtocolProfile,
    ButtonBar,
    BroadcastGroup,
    /// The per-session bar overrides and the default bar; one item, no id of its own.
    BarAssignments,
    /// The portable user settings; one item, no id of its own.
    Settings,
    /// The per-script choices and triggers; one item, no id of its own.
    ScriptSettings,
    Credential,
}

impl fmt::Display for ItemKind {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::Folder => "folder",
            Self::Session => "session",
            Self::ColorProfile => "color profile",
            Self::HighlightProfile => "highlight profile",
            Self::KeepaliveProfile => "keepalive profile",
            Self::KeyMappingProfile => "key mapping profile",
            Self::SshConfigProfile => "SSH config profile",
            Self::ProtocolProfile => "protocol profile",
            Self::ButtonBar => "button bar",
            Self::BroadcastGroup => "broadcast group",
            Self::BarAssignments => "button bar assignments",
            Self::Settings => "settings",
            Self::ScriptSettings => "script settings",
            Self::Credential => "credential",
        })
    }
}

impl ItemKind {
    /// Whether the kind is one item without an id of its own (see [`ItemRef::singleton`]).
    pub fn is_singleton(self) -> bool {
        matches!(
            self,
            Self::BarAssignments | Self::Settings | Self::ScriptSettings
        )
    }
}

/// One item of a bundle or store, by kind and id.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct ItemRef {
    pub kind: ItemKind,
    pub id: Uuid,
}

impl ItemRef {
    /// The one item of a singleton kind, which has the nil id.
    pub fn singleton(kind: ItemKind) -> Self {
        Self {
            kind,
            id: Uuid::nil(),
        }
    }
}

impl fmt::Display for ItemRef {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{} {}", self.kind, self.id)
    }
}

/// The non-secret domain objects of a bundle. This is the serialized part of the native
/// payload, so it must never gain a field that can hold a credential value.
#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Entities {
    pub folders: Vec<Folder>,
    pub sessions: Vec<Session>,
    pub color_profiles: Vec<ColorProfile>,
    pub highlight_profiles: Vec<HighlightProfile>,
    pub keepalive_profiles: Vec<KeepaliveProfile>,
    // Written only when present, so a bundle without key mappings is byte for byte what builds
    // before key mapping profiles write; a build without this key refuses a bundle that has it.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub key_mapping_profiles: Vec<KeyMappingProfile>,
    pub ssh_config_profiles: Vec<SshConfigProfile>,
    pub button_bars: Vec<ButtonBar>,
    // The protocol profile kinds and the default pointers are written only when present, so a
    // bundle without them is byte for byte what builds before protocol profiles write; a build
    // without these keys refuses a bundle that has them.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub ssh_protocol_profiles: Vec<SshProtocolProfile>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub sftp_protocol_profiles: Vec<SftpProtocolProfile>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub scp_protocol_profiles: Vec<ScpProtocolProfile>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub telnet_protocol_profiles: Vec<TelnetProtocolProfile>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub serial_protocol_profiles: Vec<SerialProtocolProfile>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub rdp_protocol_profiles: Vec<RdpProtocolProfile>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub vnc_protocol_profiles: Vec<VncProtocolProfile>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub ftp_protocol_profiles: Vec<FtpProtocolProfile>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub local_shell_protocol_profiles: Vec<LocalShellProtocolProfile>,
    /// Which exported profile was the default of its protocol where the file was made. Applied
    /// only when the user asks ([`crate::ImportPreview::make_imported_defaults`]).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub protocol_defaults: Option<ProtocolDefaults>,
    // Like the protocol profiles, written only when present so older bundles stay as they were.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub broadcast_groups: Vec<BroadcastGroup>,
    /// The bar overrides and the default bar; only sessions and bars of the bundle appear.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub bar_assignments: Option<BarAssignments>,
    /// Applied only when the user asks ([`crate::ImportPreview::apply_imported_settings`]).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub settings: Option<PortableSettings>,
    /// Script choices and triggers; written only when present, so a bundle without them is byte
    /// for byte what older builds write. A build without this key refuses a bundle that has it.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub script_settings: Option<PortableScripts>,
    /// The sources the links use, without how they are unlocked; written only when present, so
    /// a bundle without them is byte for byte what older builds write.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub credential_sources: Vec<PortableSource>,
    /// The scripts each exported vault entry allows to use its secret, only for entries that list
    /// some; written only when present. A build without this key refuses a bundle that has it.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub allowed_scripts: Vec<PortableAllowedScripts>,
    /// Link entries; not part of the entity data (see [`PortableLink`]): the payload carries
    /// them in its credential section.
    #[serde(skip)]
    pub links: Vec<PortableLink>,
}

/// The scripts one vault entry of a bundle allows to use its secret, as the vault stores them:
/// identities carried as they are, a library or built-in script by its path below its root and
/// any other file by its absolute path on the computer that exported it.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PortableAllowedScripts {
    pub credential: CredentialRef,
    pub scripts: Vec<ScriptIdentity>,
}

/// Everything one import brings in, produced by an [`crate::Importer`] or an export without
/// touching storage. Credentials are plaintext vault entries held in zeroize-on-drop
/// [`transitus_core::logging::Secret`]s until [`crate::ImportPreview::apply`] stores them in
/// the vault; `unmapped` lists source fields the importer could not map.
#[derive(Debug, Default)]
pub struct ImportBundle {
    pub entities: Entities,
    pub credentials: Vec<VaultEntry>,
    pub unmapped: Vec<UnmappedField>,
}

impl ImportBundle {
    /// Brings the sessions an older build exported to the current schema, keeping every value
    /// they store ([`Session::upgrade`]); [`Self::validate`] then refuses only a version this
    /// build cannot read.
    pub fn upgrade_older_sessions(&mut self) {
        for session in &mut self.entities.sessions {
            session.upgrade();
        }
    }

    /// Structural checks on untrusted data: per-kind counts, unique ids and current schema
    /// versions; a protocol profile id is unique across the kinds and never a built-in
    /// profile's. References to items outside the bundle are allowed; the store tolerates them.
    pub fn validate(&self) -> Result<()> {
        Entities::visit_kinds(&mut Validator::new(&self.entities))?;
        for group in &self.entities.broadcast_groups {
            if group.session_ids.len() > MAX_ITEMS_PER_KIND {
                return Err(ImportError::TooMany(ItemKind::Session));
            }
        }
        if let Some(assignments) = &self.entities.bar_assignments {
            let item = ItemRef::singleton(ItemKind::BarAssignments);
            if assignments.schema_version != BarAssignments::SCHEMA_VERSION {
                return Err(ImportError::SchemaVersion {
                    item,
                    found: assignments.schema_version,
                    expected: BarAssignments::SCHEMA_VERSION,
                });
            }
            if assignments.overrides.len() > MAX_ITEMS_PER_KIND {
                return Err(ImportError::TooMany(ItemKind::BarAssignments));
            }
        }
        if let Some(settings) = &self.entities.settings {
            settings.validate()?;
        }
        if let Some(scripts) = &self.entities.script_settings {
            scripts.validate()?;
        }
        let links = &self.entities.links;
        if self.credentials.len() + links.len() > MAX_ITEMS_PER_KIND
            || self.entities.credential_sources.len() > MAX_ITEMS_PER_KIND
        {
            return Err(ImportError::TooMany(ItemKind::Credential));
        }
        let mut seen = HashSet::with_capacity(self.credentials.len() + links.len());
        let ids = self
            .credentials
            .iter()
            .map(|entry| entry.id)
            .chain(links.iter().map(|link| link.entry.id));
        for id in ids {
            if !seen.insert(id) {
                return Err(ImportError::DuplicateId(ItemRef {
                    kind: ItemKind::Credential,
                    id: id.0,
                }));
            }
        }
        self.validate_allowed_scripts()?;
        PortableSource::validate_all(&self.entities.credential_sources)?;
        Ok(())
    }

    /// Each list names an entry once and at most [`MAX_ALLOWED_SCRIPTS`] scripts. An entry outside
    /// the bundle is allowed like any reference: nothing is written for it.
    fn validate_allowed_scripts(&self) -> Result<()> {
        let mut seen = HashSet::new();
        for allowed in &self.entities.allowed_scripts {
            let item = ItemRef {
                kind: ItemKind::Credential,
                id: allowed.credential.0,
            };
            if allowed.scripts.len() > MAX_ALLOWED_SCRIPTS {
                return Err(ImportError::TooManyAllowedScripts {
                    item,
                    max: MAX_ALLOWED_SCRIPTS,
                });
            }
            if !seen.insert(allowed.credential) {
                return Err(ImportError::DuplicateId(item));
            }
        }
        Ok(())
    }

    /// Whether the bundle holds links or sources, which only the file format that knows
    /// external credential sources can carry.
    pub fn has_external_credentials(&self) -> bool {
        !self.entities.links.is_empty() || !self.entities.credential_sources.is_empty()
    }

    /// Leaves out the key files and drive shares on a network path, which would send the user's
    /// Windows credentials to that server, and lists each without its path. An item `stores`
    /// already holds under the same id keeps its stored drive share and, where its login was a
    /// left out key file, its stored login. A credential in `held`, the entries of the target
    /// vault, keeps its references: only the incoming entry is dropped.
    pub(crate) fn without_network_paths(&mut self, stores: &Stores, held: &HashSet<CredentialRef>) {
        let mut left_out = Vec::new();
        let mut dropped = HashSet::new();
        self.credentials.retain(|entry| {
            let network =
                matches!(&entry.kind, EntryKind::KeyFileRef(path) if is_network_path(path));
            if network {
                left_out.push(UnmappedField {
                    item: credential_label(entry),
                    field: "key file on a network path".to_owned(),
                });
                if !held.contains(&entry.id) {
                    dropped.insert(entry.id);
                }
            }
            !network
        });
        let is_dropped = |choice: Option<CredentialChoice>| {
            choice
                .and_then(CredentialChoice::id)
                .is_some_and(|id| dropped.contains(&id))
        };

        // The stored logins of the items that are about to lose theirs
        let session_logins: Vec<_> = self
            .entities
            .sessions
            .iter_mut()
            .map(|session| {
                let slot = session.protocol.credential_mut()?;
                if !is_dropped(*slot) {
                    return None;
                }
                let mut stored = stores.sessions.load(session.id).ok()?.into_value();
                stored.protocol.credential_mut().copied()
            })
            .collect();
        let mut profile_logins = HashMap::new();
        macro_rules! stored_logins {
            ($($field:ident: $ty:ident = $protocol:ident,)*) => {$(
                for profile in &mut self.entities.$field {
                    if profile.login_mut().is_some_and(|login| is_dropped(login.credential))
                        && let Ok(stored) = stores.$field.load(profile.id)
                        && let Some(login) = stored.into_value().login_mut()
                    {
                        profile_logins.insert(profile.id, login.credential);
                    }
                }
            )*};
        }
        protocol_kinds!(stored_logins);

        left_out.extend(self.without_credential_refs(&dropped));

        for (session, kept) in self.entities.sessions.iter_mut().zip(session_logins) {
            if let (Some(slot), Some(kept)) = (session.protocol.credential_mut(), kept) {
                *slot = kept;
            }
        }
        for profile in self.entities.protocol_profiles_mut() {
            let id = profile.profile_id();
            if let (Some(login), Some(kept)) = (profile.login_mut(), profile_logins.get(&id)) {
                login.credential = *kept;
            }
        }

        for session in &mut self.entities.sessions {
            if let ProtocolConfig::Rdp(rdp) = &mut session.protocol
                && on_network(&rdp.channels.drive)
            {
                rdp.channels.drive = match stores.sessions.load(session.id).map(Loaded::into_value)
                {
                    Ok(Session {
                        protocol: ProtocolConfig::Rdp(stored),
                        ..
                    }) => stored.channels.drive,
                    _ => Some(RdpShare::Off),
                };
                left_out.push(drive_field(session.name.clone()));
            }
        }
        for profile in &mut self.entities.rdp_protocol_profiles {
            if on_network(&profile.rdp.drive) {
                profile.rdp.drive = match stores.rdp_protocol_profiles.load(profile.id) {
                    Ok(stored) => stored.into_value().rdp.drive,
                    Err(_) => Some(RdpShare::Off),
                };
                left_out.push(drive_field(format!("RDP: {}", profile.name)));
            }
        }
        self.unmapped.extend(left_out);
    }

    /// Clears the session, proxy and gateway references to the credentials in `ids`, which an
    /// import leaves out, and lists every cleared reference. Button strings are not rewritten: each
    /// button that reads one of the credentials is listed and fails when it is sent.
    pub fn without_credential_refs(&mut self, ids: &HashSet<CredentialRef>) -> Vec<UnmappedField> {
        let mut cleared = Vec::new();
        self.entities
            .allowed_scripts
            .retain(|allowed| !ids.contains(&allowed.credential));
        for session in &mut self.entities.sessions {
            let mut count = session
                .protocol
                .credential_mut()
                .map_or(0, |slot| usize::from(clear_unit(slot, ids)));
            if let Some(Some(ProxyChoice::Via(
                ProxyRef::Http { credential, .. } | ProxyRef::Socks { credential, .. },
            ))) = session.protocol.proxy_mut()
            {
                count += usize::from(clear(credential, ids));
            }
            if let Some(gateway) = session.protocol.rdp_gateway_mut()
                && gateway.credential.id().is_some_and(|id| ids.contains(&id))
            {
                // Asking is explicit, so the session neither inherits nor reuses the session login.
                gateway.credential = GatewayCredential::Ask;
                count += 1;
            }
            if let Some(ssh) = session.protocol.ssh_mut() {
                count += clear_forward_credentials(ssh.options.forwards.iter_mut().flatten(), ids);
            }
            cleared.extend((0..count).map(|_| credential_field(session.name.clone())));
        }
        for profile in self.entities.protocol_profiles_mut() {
            let count = profile.clear_credentials(ids);
            let label = format!("{}: {}", profile.protocol().label(), profile.profile_name());
            cleared.extend((0..count).map(|_| credential_field(label.clone())));
        }
        if let Some(settings) = &mut self.entities.settings
            && settings.credential().is_some_and(|id| ids.contains(&id))
        {
            settings.clear_credential();
            cleared.push(credential_field("settings: proxy".to_owned()));
        }
        for bar in &self.entities.button_bars {
            for button in &bar.buttons {
                if let ButtonAction::SendString(text) = &button.action
                    && text.credentials().iter().any(|id| ids.contains(id))
                {
                    cleared.push(credential_field(format!("{}: {}", bar.name, button.label)));
                }
            }
        }
        cleared
    }
}

fn on_network(drive: &Option<RdpShare<RdpDriveShare>>) -> bool {
    matches!(drive, Some(RdpShare::On(share)) if is_network_path(&share.path))
}

fn drive_field(item: String) -> UnmappedField {
    UnmappedField {
        item,
        field: "drive share on a network path".to_owned(),
    }
}

/// Empties `slot` when it holds one of `ids`.
fn clear(slot: &mut Option<CredentialRef>, ids: &HashSet<CredentialRef>) -> bool {
    let held = slot.is_some_and(|id| ids.contains(&id));
    if held {
        *slot = None;
    }
    held
}

/// Clears a session credential held in `ids` to an explicit "no stored credential", so the
/// session does not inherit one in its place.
fn clear_unit(slot: &mut Option<CredentialChoice>, ids: &HashSet<CredentialRef>) -> bool {
    let held = slot
        .and_then(CredentialChoice::id)
        .is_some_and(|id| ids.contains(&id));
    if held {
        *slot = Some(CredentialChoice::None);
    }
    held
}

fn credential_field(item: String) -> UnmappedField {
    UnmappedField {
        item,
        field: "credential".to_owned(),
    }
}

pub(crate) fn credential_ref(entry: &VaultEntry) -> ItemRef {
    ItemRef {
        kind: ItemKind::Credential,
        id: entry.id.0,
    }
}

/// A display name for a credential: its label, or else its kind, which is all it reveals.
pub(crate) fn credential_label(entry: &VaultEntry) -> String {
    entry.label.clone().unwrap_or_else(|| {
        match entry.kind {
            EntryKind::Password(_) => "password",
            EntryKind::SshKey { .. } => "SSH key",
            EntryKind::KeyFileRef(_) => "key file reference",
        }
        .to_owned()
    })
}

/// A stored domain type an import handles generically.
pub(crate) trait Entity: StoredEntity + PartialEq + 'static {
    const KIND: ItemKind;

    /// The name a preview lists the item under; a protocol profile also names its protocol.
    fn label(&self) -> String;
    /// Gives the item a new id and marks its name as imported.
    fn rename(&mut self, id: Uuid);
    fn all(entities: &Entities) -> &Vec<Self>;
    fn store(stores: &Stores) -> &TypedStore<Self>;

    /// Whether the item carries the id of a profile that ships with the app.
    fn uses_builtin_id(&self) -> bool;

    fn item(&self) -> ItemRef {
        ItemRef {
            kind: Self::KIND,
            id: Self::id_uuid(self.id()),
        }
    }
}

macro_rules! impl_entity {
    ($ty:ty, $kind:ident, $field:ident) => {
        impl_entity!(
            $ty,
            $kind,
            $field,
            |item: &$ty| item.name.clone(),
            |_: &$ty| false
        );
    };
    ($ty:ty, $kind:ident, $field:ident, profile) => {
        impl_entity!($ty, $kind, $field, |item: &$ty| item.name.clone());
    };
    ($ty:ty, $kind:ident, $field:ident, $label:expr) => {
        impl_entity!($ty, $kind, $field, $label, |item: &$ty| {
            <$ty as ProfileKind>::is_builtin(item.id)
        });
    };
    ($ty:ty, $kind:ident, $field:ident, $label:expr, $builtin:expr) => {
        impl Entity for $ty {
            const KIND: ItemKind = ItemKind::$kind;

            fn label(&self) -> String {
                $label(self)
            }

            fn uses_builtin_id(&self) -> bool {
                $builtin(self)
            }

            fn rename(&mut self, id: Uuid) {
                self.id = <$ty as StoredEntity>::id_from_uuid(id);
                self.name.push_str(RENAMED_SUFFIX);
            }

            fn all(entities: &Entities) -> &Vec<Self> {
                &entities.$field
            }

            fn store(stores: &Stores) -> &TypedStore<Self> {
                &stores.$field
            }
        }
    };
}

impl_entity!(Folder, Folder, folders);
impl_entity!(Session, Session, sessions);
impl_entity!(ColorProfile, ColorProfile, color_profiles, profile);
impl_entity!(
    HighlightProfile,
    HighlightProfile,
    highlight_profiles,
    profile
);
impl_entity!(
    KeepaliveProfile,
    KeepaliveProfile,
    keepalive_profiles,
    profile
);
impl_entity!(
    KeyMappingProfile,
    KeyMappingProfile,
    key_mapping_profiles,
    profile
);
impl_entity!(
    SshConfigProfile,
    SshConfigProfile,
    ssh_config_profiles,
    profile
);
impl_entity!(ButtonBar, ButtonBar, button_bars, profile);
impl_entity!(BroadcastGroup, BroadcastGroup, broadcast_groups);

macro_rules! impl_protocol_entities {
    ($($field:ident: $ty:ident = $protocol:ident,)*) => {
        $(impl_entity!($ty, ProtocolProfile, $field, |item: &$ty| format!(
            "{}: {}",
            ProfileProtocol::$protocol.label(),
            item.name
        ));)*
    };
}

protocol_kinds!(impl_protocol_entities);

/// Runs once per entity kind.
pub(crate) trait EntityVisitor {
    fn visit<T: Entity>(&mut self) -> Result<()>;
}

/// A protocol and the profile that is its default.
pub(crate) type DefaultPointer = (ProfileProtocol, ProtocolProfileId);

impl Entities {
    /// Visits every kind in write order: anything a later kind can reference comes first, so
    /// a partially applied import never holds a session pointing at an unwritten folder or
    /// profile. A profile's jump host is the one reference that points forward.
    pub(crate) fn visit_kinds(visitor: &mut impl EntityVisitor) -> Result<()> {
        visitor.visit::<SshConfigProfile>()?;
        visitor.visit::<ColorProfile>()?;
        visitor.visit::<HighlightProfile>()?;
        visitor.visit::<KeepaliveProfile>()?;
        visitor.visit::<KeyMappingProfile>()?;
        macro_rules! visit_protocol_kinds {
            ($($field:ident: $ty:ident = $protocol:ident,)*) => {
                $(visitor.visit::<$ty>()?;)*
            };
        }
        protocol_kinds!(visit_protocol_kinds);
        visitor.visit::<Folder>()?;
        visitor.visit::<ButtonBar>()?;
        visitor.visit::<Session>()?;
        visitor.visit::<BroadcastGroup>()
    }

    /// The items that name a vault entry `counts` picks: sessions, protocol profiles, button bars
    /// and the proxy of the settings. A field added here belongs in
    /// [`ImportBundle::without_credential_refs`] too.
    pub(crate) fn naming_credentials(
        &self,
        counts: impl Fn(CredentialRef) -> bool,
    ) -> HashSet<ItemRef> {
        let item = |kind, id| ItemRef { kind, id };
        let mut naming = HashSet::new();
        for session in &self.sessions {
            let protocol = &session.protocol;
            let forwards = protocol.ssh().and_then(|ssh| ssh.options.forwards.as_ref());
            let named = protocol
                .credential()
                .into_iter()
                .chain(protocol.proxy().and_then(ProxyRef::credential))
                .chain(protocol.rdp_gateway().and_then(|it| it.credential.id()))
                .chain(
                    forwards
                        .into_iter()
                        .flatten()
                        .filter_map(PortForwardSpec::socks_credential),
                )
                .any(&counts);
            if named {
                naming.insert(item(ItemKind::Session, session.id.0));
            }
        }
        for profile in self.protocol_profiles() {
            if profile.credentials().into_iter().any(&counts) {
                naming.insert(item(ItemKind::ProtocolProfile, profile.profile_id().0));
            }
        }
        for bar in &self.button_bars {
            let named = bar.buttons.iter().any(|button| match &button.action {
                ButtonAction::SendString(text) => text.credentials().into_iter().any(&counts),
                ButtonAction::RunScriptHook(_) => false,
            });
            if named {
                naming.insert(item(ItemKind::ButtonBar, bar.id.0));
            }
        }
        let proxy = self
            .settings
            .as_ref()
            .and_then(PortableSettings::credential);
        if proxy.is_some_and(&counts) {
            naming.insert(ItemRef::singleton(ItemKind::Settings));
        }
        naming
    }

    /// Every protocol profile of the bundle, of every kind.
    pub(crate) fn protocol_profiles(&self) -> Vec<&dyn ProfileLinks> {
        let mut all: Vec<&dyn ProfileLinks> = Vec::new();
        macro_rules! collect {
            ($($field:ident: $ty:ident = $protocol:ident,)*) => {
                $(all.extend(self.$field.iter().map(|p| p as &dyn ProfileLinks));)*
            };
        }
        protocol_kinds!(collect);
        all
    }

    pub(crate) fn protocol_profiles_mut(&mut self) -> Vec<&mut dyn ProfileLinks> {
        let mut all: Vec<&mut dyn ProfileLinks> = Vec::new();
        macro_rules! collect {
            ($($field:ident: $ty:ident = $protocol:ident,)*) => {
                $(all.extend(self.$field.iter_mut().map(|p| p as &mut dyn ProfileLinks));)*
            };
        }
        protocol_kinds!(collect);
        all
    }

    /// The names a preview lists the protocol profiles under, each with its protocol.
    pub fn protocol_profile_labels(&self) -> Vec<String> {
        let mut labels = Vec::new();
        macro_rules! collect {
            ($($field:ident: $ty:ident = $protocol:ident,)*) => {
                $(labels.extend(self.$field.iter().map(Entity::label));)*
            };
        }
        protocol_kinds!(collect);
        labels
    }

    /// The default pointers of the file that name a profile of the bundle, one per protocol at
    /// most; a pointer to anything else is ignored.
    pub(crate) fn default_pointers(&self) -> Vec<DefaultPointer> {
        let Some(defaults) = &self.protocol_defaults else {
            return Vec::new();
        };
        let held: HashSet<DefaultPointer> = self
            .protocol_profiles()
            .into_iter()
            .map(|profile| (profile.protocol(), profile.profile_id()))
            .collect();
        ProfileProtocol::ALL
            .into_iter()
            .filter_map(|protocol| Some((protocol, defaults.get(protocol)?)))
            .filter(|pointer| held.contains(pointer))
            .collect()
    }

    /// Moves renamed items to their new ids and rewrites every reference to them inside the
    /// bundle, so the imported set stays self-consistent.
    pub(crate) fn apply_renames(&mut self, renames: &Renames) {
        renames.rename_all(&mut self.folders);
        renames.rename_all(&mut self.sessions);
        renames.rename_all(&mut self.color_profiles);
        renames.rename_all(&mut self.highlight_profiles);
        renames.rename_all(&mut self.keepalive_profiles);
        renames.rename_all(&mut self.key_mapping_profiles);
        renames.rename_all(&mut self.ssh_config_profiles);
        renames.rename_all(&mut self.button_bars);
        renames.rename_all(&mut self.broadcast_groups);
        macro_rules! rename_protocol_kinds {
            ($($field:ident: $ty:ident = $protocol:ident,)*) => {
                $(renames.rename_all(&mut self.$field);)*
            };
        }
        protocol_kinds!(rename_protocol_kinds);

        for folder in &mut self.folders {
            if let Some(parent) = &mut folder.parent {
                renames.remap(ItemKind::Folder, &mut parent.0);
            }
        }
        for session in &mut self.sessions {
            if let Some(folder) = &mut session.folder {
                renames.remap(ItemKind::Folder, &mut folder.0);
            }
            if let Some(ProtocolProfileId(profile)) = &mut session.protocol_profile {
                renames.remap(ItemKind::ProtocolProfile, profile);
            }
            renames.remap_choice(&mut session.terminal.color_profile);
            renames.remap_choice(&mut session.terminal.highlight_profile);
            renames.remap_choice(&mut session.terminal.keepalive_profile);
            renames.remap_choice(&mut session.terminal.key_mapping_profile);
            if let Some(ssh) = session.protocol.ssh_mut()
                && let Some(SshConfigProfileId(profile)) = &mut ssh.algorithm_profile
            {
                renames.remap(ItemKind::SshConfigProfile, profile);
            }
            if let Some(Some(ProxyChoice::Via(ProxyRef::Session(SessionId(jump))))) =
                session.protocol.proxy_mut()
            {
                renames.remap(ItemKind::Session, jump);
            }
        }
        for profile in self.protocol_profiles_mut() {
            if let Some(terminal) = profile.terminal_mut() {
                renames.remap_choice(&mut terminal.color_profile);
                renames.remap_choice(&mut terminal.highlight_profile);
                renames.remap_choice(&mut terminal.key_mapping_profile);
            }
            if let Some(keepalive) = profile.keepalive_mut() {
                renames.remap_choice(&mut keepalive.keepalive);
            }
            if let Some(ssh) = profile.ssh_mut()
                && let Some(AlgorithmChoice::Profile(SshConfigProfileId(algorithm))) =
                    &mut ssh.algorithms
            {
                renames.remap(ItemKind::SshConfigProfile, algorithm);
            }
            if let Some(group) = profile.connect_through_mut()
                && let Some(ProxyChoice::Via(ProxyRef::Session(SessionId(jump)))) =
                    &mut group.connect_through
            {
                renames.remap(ItemKind::Session, jump);
            }
        }
        if let Some(defaults) = &mut self.protocol_defaults {
            for protocol in ProfileProtocol::ALL {
                if let Some(ProtocolProfileId(mut id)) = defaults.get(protocol) {
                    renames.remap(ItemKind::ProtocolProfile, &mut id);
                    defaults.set(protocol, Some(ProtocolProfileId(id)));
                }
            }
        }
        for group in &mut self.broadcast_groups {
            for SessionId(session) in &mut group.session_ids {
                renames.remap(ItemKind::Session, session);
            }
        }
        if let Some(assignments) = &mut self.bar_assignments {
            if let Some(ButtonBarId(bar)) = &mut assignments.default_bar {
                renames.remap(ItemKind::ButtonBar, bar);
            }
            for entry in &mut assignments.overrides {
                renames.remap(ItemKind::Session, &mut entry.session.0);
                renames.remap(ItemKind::ButtonBar, &mut entry.bar.0);
            }
        }
    }
}

/// The bar assignments an import leaves: `existing` plus the incoming ones. An incoming override
/// replaces the stored one only for a session the import writes (`written`); for a session it
/// leaves as it is, the stored override stays. The stored default bar stays when there is one.
pub(crate) fn merge_assignments(
    existing: Option<&BarAssignments>,
    incoming: &BarAssignments,
    written: impl Fn(SessionId) -> bool,
) -> BarAssignments {
    let mut merged = existing.cloned().unwrap_or_else(BarAssignments::new);
    merged.default_bar = merged.default_bar.or(incoming.default_bar);
    for entry in &incoming.overrides {
        let stored = merged.overrides.contains(entry);
        if !stored && (written(entry.session) || !merged.has_override(entry.session)) {
            merged.set_override(entry.session, entry.bar);
        }
    }
    merged
}

/// New ids for items imported under [`crate::ConflictResolution::Rename`].
#[derive(Debug, Default)]
pub(crate) struct Renames(HashMap<ItemRef, Uuid>);

impl Renames {
    pub(crate) fn insert(&mut self, from: ItemRef, to: Uuid) {
        self.0.insert(from, to);
    }

    pub(crate) fn get(&self, item: ItemRef) -> Option<Uuid> {
        self.0.get(&item).copied()
    }

    fn remap(&self, kind: ItemKind, id: &mut Uuid) {
        if let Some(new) = self.get(ItemRef { kind, id: *id }) {
            *id = new;
        }
    }

    /// Remaps the profile a unit chooses; an unset unit and `Off` name none.
    fn remap_choice<Id: UnitProfile>(&self, unit: &mut Option<ProfileChoice<Id>>) {
        if let Some(ProfileChoice::Use(id)) = unit {
            self.remap(Id::KIND, id.uuid_mut());
        }
    }

    fn rename_all<T: Entity>(&self, items: &mut [T]) {
        for item in items {
            if let Some(new) = self.get(item.item()) {
                item.rename(new);
            }
        }
    }
}

/// A profile id a unit can hold, so one remap serves the color, highlight, keepalive and key mapping units.
trait UnitProfile {
    const KIND: ItemKind;

    fn uuid_mut(&mut self) -> &mut Uuid;
}

macro_rules! unit_profiles {
    ($($id:ident => $kind:ident),*) => {$(
        impl UnitProfile for $id {
            const KIND: ItemKind = ItemKind::$kind;

            fn uuid_mut(&mut self) -> &mut Uuid {
                &mut self.0
            }
        }
    )*};
}

unit_profiles!(
    ColorProfileId => ColorProfile,
    HighlightProfileId => HighlightProfile,
    KeepaliveProfileId => KeepaliveProfile,
    KeyMappingProfileId => KeyMappingProfile
);

struct Validator<'a> {
    entities: &'a Entities,
    /// Every item seen so far, so a protocol profile id repeats across the kinds too.
    seen: HashSet<ItemRef>,
}

impl<'a> Validator<'a> {
    fn new(entities: &'a Entities) -> Self {
        Self {
            entities,
            seen: HashSet::new(),
        }
    }
}

impl EntityVisitor for Validator<'_> {
    fn visit<T: Entity>(&mut self) -> Result<()> {
        let items = T::all(self.entities);
        if items.len() > MAX_ITEMS_PER_KIND {
            return Err(ImportError::TooMany(T::KIND));
        }
        for item in items {
            if item.schema_version() != T::SCHEMA_VERSION {
                return Err(ImportError::SchemaVersion {
                    item: item.item(),
                    found: item.schema_version(),
                    expected: T::SCHEMA_VERSION,
                });
            }
            if item.uses_builtin_id() {
                return Err(ImportError::Invalid(format!(
                    "the {} `{}` uses the id of a built-in profile",
                    T::KIND,
                    item.label()
                )));
            }
            if !self.seen.insert(item.item()) {
                return Err(ImportError::DuplicateId(item.item()));
            }
        }
        Ok(())
    }
}
