use std::collections::{HashMap, HashSet};
use std::fmt;

use serde::{Deserialize, Serialize};
use transitus_core::button_bar::ButtonAction;
use transitus_core::model::{
    ButtonBar, ColorProfile, CredentialChoice, CredentialRef, Folder, HighlightProfile,
    KeepaliveProfile, ProxyChoice, ProxyRef, Session, SessionId, SshConfigProfile,
    SshConfigProfileId,
};
use transitus_core::storage::{StoredEntity, TypedStore};
use transitus_vault::{EntryKind, VaultEntry};
use uuid::Uuid;

use crate::error::{ImportError, Result};
use crate::importer::UnmappedField;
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
    SshConfigProfile,
    ButtonBar,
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
            Self::SshConfigProfile => "SSH config profile",
            Self::ButtonBar => "button bar",
            Self::Credential => "credential",
        })
    }
}

/// One item of a bundle or store, by kind and id.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct ItemRef {
    pub kind: ItemKind,
    pub id: Uuid,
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
    pub ssh_config_profiles: Vec<SshConfigProfile>,
    pub button_bars: Vec<ButtonBar>,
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
    /// versions. References to items outside the bundle are allowed; the store tolerates them.
    pub fn validate(&self) -> Result<()> {
        Entities::visit_kinds(&mut Validator(&self.entities))?;
        if self.credentials.len() > MAX_ITEMS_PER_KIND {
            return Err(ImportError::TooMany(ItemKind::Credential));
        }
        let mut seen = HashSet::with_capacity(self.credentials.len());
        for entry in &self.credentials {
            if !seen.insert(entry.id) {
                return Err(ImportError::DuplicateId(credential_ref(entry)));
            }
        }
        Ok(())
    }

    /// Clears the session and proxy references to the credentials in `ids`, which an import
    /// leaves out, and lists every cleared reference. Button strings are not rewritten: each
    /// button that reads one of the credentials is listed and fails when it is sent.
    pub fn without_credential_refs(&mut self, ids: &HashSet<CredentialRef>) -> Vec<UnmappedField> {
        let mut cleared = Vec::new();
        for session in &mut self.entities.sessions {
            let mut count = usize::from(clear_unit(session.protocol.credential_mut(), ids));
            if let Some(Some(ProxyChoice::Via(
                ProxyRef::Http { credential, .. } | ProxyRef::Socks { credential, .. },
            ))) = session.protocol.proxy_mut()
            {
                count += usize::from(clear(credential, ids));
            }
            cleared.extend((0..count).map(|_| credential_field(session.name.clone())));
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

    fn name(&self) -> &str;
    /// Gives the item a new id and marks its name as imported.
    fn rename(&mut self, id: Uuid);
    fn all(entities: &Entities) -> &Vec<Self>;
    fn store(stores: &Stores) -> &TypedStore<Self>;

    fn item(&self) -> ItemRef {
        ItemRef {
            kind: Self::KIND,
            id: Self::id_uuid(self.id()),
        }
    }
}

macro_rules! impl_entity {
    ($ty:ty, $kind:ident, $field:ident) => {
        impl Entity for $ty {
            const KIND: ItemKind = ItemKind::$kind;

            fn name(&self) -> &str {
                &self.name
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
impl_entity!(ColorProfile, ColorProfile, color_profiles);
impl_entity!(HighlightProfile, HighlightProfile, highlight_profiles);
impl_entity!(KeepaliveProfile, KeepaliveProfile, keepalive_profiles);
impl_entity!(SshConfigProfile, SshConfigProfile, ssh_config_profiles);
impl_entity!(ButtonBar, ButtonBar, button_bars);

/// Runs once per entity kind.
pub(crate) trait EntityVisitor {
    fn visit<T: Entity>(&mut self) -> Result<()>;
}

impl Entities {
    /// Visits every kind in write order: anything a later kind can reference comes first, so
    /// a partially applied import never holds a session pointing at an unwritten folder.
    pub(crate) fn visit_kinds(visitor: &mut impl EntityVisitor) -> Result<()> {
        visitor.visit::<SshConfigProfile>()?;
        visitor.visit::<ColorProfile>()?;
        visitor.visit::<HighlightProfile>()?;
        visitor.visit::<KeepaliveProfile>()?;
        visitor.visit::<Folder>()?;
        visitor.visit::<ButtonBar>()?;
        visitor.visit::<Session>()
    }

    /// Moves renamed items to their new ids and rewrites every reference to them inside the
    /// bundle, so the imported set stays self-consistent.
    pub(crate) fn apply_renames(&mut self, renames: &Renames) {
        renames.rename_all(&mut self.folders);
        renames.rename_all(&mut self.sessions);
        renames.rename_all(&mut self.color_profiles);
        renames.rename_all(&mut self.highlight_profiles);
        renames.rename_all(&mut self.keepalive_profiles);
        renames.rename_all(&mut self.ssh_config_profiles);
        renames.rename_all(&mut self.button_bars);

        for folder in &mut self.folders {
            if let Some(parent) = &mut folder.parent {
                renames.remap(ItemKind::Folder, &mut parent.0);
            }
        }
        for session in &mut self.sessions {
            if let Some(folder) = &mut session.folder {
                renames.remap(ItemKind::Folder, &mut folder.0);
            }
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
    }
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

    fn rename_all<T: Entity>(&self, items: &mut [T]) {
        for item in items {
            if let Some(new) = self.get(item.item()) {
                item.rename(new);
            }
        }
    }
}

struct Validator<'a>(&'a Entities);

impl EntityVisitor for Validator<'_> {
    fn visit<T: Entity>(&mut self) -> Result<()> {
        let items = T::all(self.0);
        if items.len() > MAX_ITEMS_PER_KIND {
            return Err(ImportError::TooMany(T::KIND));
        }
        let mut seen = HashSet::with_capacity(items.len());
        for item in items {
            if item.schema_version() != T::SCHEMA_VERSION {
                return Err(ImportError::SchemaVersion {
                    item: item.item(),
                    found: item.schema_version(),
                    expected: T::SCHEMA_VERSION,
                });
            }
            if !seen.insert(item.item().id) {
                return Err(ImportError::DuplicateId(item.item()));
            }
        }
        Ok(())
    }
}
