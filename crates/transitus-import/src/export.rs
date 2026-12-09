use std::collections::{HashMap, HashSet};
use std::io;

use transitus_core::button_bar::{BarAssignments, ButtonAction};
use transitus_core::logging::Secret;
use transitus_core::model::{
    BroadcastGroupId, ButtonBarId, ColorProfileId, CredentialRef, Folder, FolderId,
    HighlightProfileId, KeepaliveProfileId, KeyMappingProfileId, PortForwardSpec, ProfileProtocol,
    ProtocolProfileId, ProxyRef, Session, SessionId, SshConfigProfileId,
};
use transitus_core::profiles::protocol::ProtocolDefaults;
use transitus_core::storage::{LoadError, StoredEntity, TypedStore};
use transitus_vault::{EntryOrigin, KdfParams, LinkEntry, Vault, VaultEntry, VaultError};

use crate::bundle::{DefaultPointer, Entities, ImportBundle, PortableAllowedScripts};
use crate::error::{ImportError, Result};
use crate::external::{PortableLink, PortableSource, SourcesAccess};
use crate::format::Passphrase;
use crate::protocol::{ProfileLinks, ProfileRefs, protocol_kinds};
use crate::scripts::{PortableScripts, ScriptConfigAccess, VaultLabels};
use crate::settings::{PortableSettings, SettingsAccess};
use crate::stores::Stores;

/// A stored protocol profile: its protocol picks the store, since the ids of the kinds
/// share one type.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct ProfileRef {
    pub protocol: ProfileProtocol,
    pub id: ProtocolProfileId,
}

/// Which items to export. A folder brings its whole subtree; every exported folder and
/// session brings its ancestor folders, its jump-host sessions, its protocol profile and the
/// color, highlight, keepalive, key mapping and SSH config profiles it uses. A protocol profile brings the
/// same, its jump-host session (with that session's own closure) and its credential, so the set
/// imports into an empty store intact. With any protocol profile selected, a session that
/// names none brings the default profile of its protocol. References to items that no longer
/// exist (and the built-in profiles, which every install has) are exported as they are. A
/// broadcast group brings every session it lists, with that session's own closure. The bar
/// assignments bring the default bar; an override whose session or bar is not in the export is
/// left out, so the file never points at an item it does not hold. The settings (see
/// [`PortableSettings`]) need [`Exporter::with_settings`].
#[derive(Clone, Debug, Default)]
pub struct Selection {
    pub folders: Vec<FolderId>,
    pub sessions: Vec<SessionId>,
    pub color_profiles: Vec<ColorProfileId>,
    pub highlight_profiles: Vec<HighlightProfileId>,
    pub keepalive_profiles: Vec<KeepaliveProfileId>,
    pub key_mapping_profiles: Vec<KeyMappingProfileId>,
    pub ssh_config_profiles: Vec<SshConfigProfileId>,
    pub protocol_profiles: Vec<ProfileRef>,
    pub button_bars: Vec<ButtonBarId>,
    pub broadcast_groups: Vec<BroadcastGroupId>,
    pub bar_assignments: bool,
    pub settings: bool,
    /// Off unless explicitly requested: then every credential the exported sessions, protocol
    /// profiles, proxies and button strings refer to is included, still only inside the
    /// encrypted file.
    pub include_credentials: bool,
    /// The listed protocol profiles are every one worth keeping (a full backup), so a session
    /// that names none does not bring in the default profile of its protocol on top, which
    /// would put an empty one back.
    pub skip_default_pull: bool,
}

impl Selection {
    /// Every stored item, without credentials: a full backup. A protocol profile that sets
    /// nothing and that no stored session names (the empty "Default" a fresh install creates) is
    /// left out. The settings live outside the stores, so a caller that wants them sets
    /// [`Selection::settings`].
    pub fn everything(stores: &Stores) -> io::Result<Self> {
        let named: HashSet<(ProfileProtocol, ProtocolProfileId)> = stores
            .sessions
            .list()?
            .into_iter()
            .filter_map(|id| stores.sessions.load(id).ok())
            .filter_map(|loaded| {
                let session = loaded.into_value();
                Some((
                    ProfileProtocol::of(&session.protocol),
                    session.protocol_profile?,
                ))
            })
            .collect();
        let mut protocol_profiles = Vec::new();
        macro_rules! list {
            ($($field:ident: $ty:ident = $protocol:ident,)*) => {
                $(for id in stores.$field.list()? {
                    // A profile that cannot be read stays selected, so the export reports it.
                    let empty = stores.$field.load(id).is_ok_and(|loaded| loaded.value().sets_nothing());
                    if !empty || named.contains(&(ProfileProtocol::$protocol, id)) {
                        protocol_profiles.push(ProfileRef {
                            protocol: ProfileProtocol::$protocol,
                            id,
                        });
                    }
                })*
            };
        }
        protocol_kinds!(list);
        Ok(Self {
            folders: stores.folders.list()?,
            sessions: stores.sessions.list()?,
            color_profiles: stores.color_profiles.list()?,
            highlight_profiles: stores.highlight_profiles.list()?,
            keepalive_profiles: stores.keepalive_profiles.list()?,
            key_mapping_profiles: stores.key_mapping_profiles.list()?,
            ssh_config_profiles: stores.ssh_config_profiles.list()?,
            protocol_profiles,
            button_bars: stores.button_bars.list()?,
            broadcast_groups: stores.broadcast_groups.list()?,
            bar_assignments: true,
            settings: false,
            include_credentials: false,
            skip_default_pull: true,
        })
    }
}

/// Builds native export files. There is no plaintext output: [`Exporter::export`] always
/// encrypts, and [`Exporter::bundle`] only returns in-memory data.
pub struct Exporter<'a> {
    stores: &'a Stores,
    vault: Option<&'a Vault>,
    settings: Option<&'a dyn SettingsAccess>,
    scripts: Option<&'a dyn ScriptConfigAccess>,
    sources: Option<&'a dyn SourcesAccess>,
    pub(crate) kdf: KdfParams,
}

impl<'a> Exporter<'a> {
    pub fn new(stores: &'a Stores) -> Self {
        Self {
            stores,
            vault: None,
            settings: None,
            scripts: None,
            sources: None,
            kdf: KdfParams::RECOMMENDED,
        }
    }

    /// Where [`Selection::settings`] reads the user settings from.
    #[must_use]
    pub fn with_settings(mut self, settings: &'a dyn SettingsAccess) -> Self {
        self.settings = Some(settings);
        self
    }

    /// Where the script choices and triggers are read from. An export with this attached holds
    /// them (secret bindings left out, see [`PortableScripts`]); without it, none.
    #[must_use]
    pub fn with_script_settings(mut self, scripts: &'a dyn ScriptConfigAccess) -> Self {
        self.scripts = Some(scripts);
        self
    }

    /// Where the sources of exported link entries are read from. Without it a link is exported
    /// without its source, which an import then leaves for the user to set up.
    #[must_use]
    pub fn with_credential_sources(mut self, sources: &'a dyn SourcesAccess) -> Self {
        self.sources = Some(sources);
        self
    }

    /// The unlocked vault credentials are read from; needed only with
    /// [`Selection::include_credentials`].
    #[must_use]
    pub fn with_vault(mut self, vault: &'a Vault) -> Self {
        self.vault = Some(vault);
        self
    }

    #[cfg(test)]
    pub(crate) fn with_kdf(mut self, kdf: KdfParams) -> Self {
        self.kdf = kdf;
        self
    }

    /// Encrypts the selection under `passphrase` into a complete export file.
    pub fn export(&self, selection: &Selection, passphrase: &Passphrase) -> Result<Vec<u8>> {
        self.bundle(selection)?.seal_with(passphrase, self.kdf)
    }

    /// Resolves the selection (see [`Selection`]) into the items an export holds.
    pub fn bundle(&self, selection: &Selection) -> Result<ImportBundle> {
        let stores = self.stores;
        let tree = Tree::load(stores)?;
        let subtree = tree.subtree(&selection.folders)?;
        let with_defaults = !selection.protocol_profiles.is_empty() && !selection.skip_default_pull;
        let mut closure = Closure::new(stores, &tree, with_defaults);
        for &profile in &selection.protocol_profiles {
            closure.add_profile(profile, true)?;
        }
        for id in tree.session_ids(&subtree, &selection.sessions)? {
            closure.add_session(id)?;
        }
        let groups = load(&stores.broadcast_groups, &selection.broadcast_groups)?;
        for id in groups.iter().flat_map(|group| group.session_ids.iter()) {
            closure.add_session(*id)?;
        }
        let (sessions, mut entities) = closure.finish()?;
        entities.folders = tree.folders(subtree, &sessions);
        entities.button_bars = load(&stores.button_bars, &selection.button_bars)?;
        entities.broadcast_groups = groups;
        entities.bar_assignments = self.assignments(selection, &sessions, &mut entities)?;
        entities.settings = self.settings(selection)?;
        entities.script_settings = self
            .scripts
            .map(|access| access.current())
            .transpose()?
            .and_then(|entries| PortableScripts::of(&entries, &VaultLabels::of(self.vault)));

        let refs: Vec<ProfileRefs> = sessions
            .iter()
            .map(ProfileRefs::of_session)
            .chain(
                entities
                    .protocol_profiles()
                    .into_iter()
                    .map(ProfileRefs::of_profile),
            )
            .collect();
        entities.color_profiles = with_referenced(
            &stores.color_profiles,
            &selection.color_profiles,
            refs.iter().filter_map(|refs| refs.color),
        )?;
        entities.highlight_profiles = with_referenced(
            &stores.highlight_profiles,
            &selection.highlight_profiles,
            refs.iter().filter_map(|refs| refs.highlight),
        )?;
        entities.keepalive_profiles = with_referenced(
            &stores.keepalive_profiles,
            &selection.keepalive_profiles,
            refs.iter().filter_map(|refs| refs.keepalive),
        )?;
        entities.key_mapping_profiles = with_referenced(
            &stores.key_mapping_profiles,
            &selection.key_mapping_profiles,
            refs.iter().filter_map(|refs| refs.key_mapping),
        )?;
        entities.ssh_config_profiles = with_referenced(
            &stores.ssh_config_profiles,
            &selection.ssh_config_profiles,
            refs.iter().filter_map(|refs| refs.algorithm),
        )?;
        entities.protocol_defaults = self.protocol_defaults(&entities)?;
        let (credentials, links, allowed_scripts) = if selection.include_credentials {
            self.credentials(&sessions, &entities)?
        } else {
            Default::default()
        };
        entities.allowed_scripts = allowed_scripts;
        entities.credential_sources = self.credential_sources(&links)?;
        entities.links = links;
        entities.sessions = sessions;
        Ok(ImportBundle {
            entities,
            credentials,
            unmapped: Vec::new(),
        })
    }

    /// The stored bar assignments cut down to what the export holds. The default bar joins the
    /// bars when it still exists; an override stays only when its session and its bar are in
    /// the export.
    fn assignments(
        &self,
        selection: &Selection,
        sessions: &[Session],
        entities: &mut Entities,
    ) -> Result<Option<BarAssignments>> {
        if !selection.bar_assignments {
            return Ok(None);
        }
        let Some(stored) = self.stores.assignments()? else {
            return Ok(None);
        };
        let mut default_bar = None;
        if let Some(id) = stored.default_bar {
            match self.stores.button_bars.load(id) {
                Ok(bar) => {
                    default_bar = Some(id);
                    if entities.button_bars.iter().all(|held| held.id != id) {
                        entities.button_bars.push(bar.into_value());
                        entities.button_bars.sort_by_key(|bar| bar.id.0);
                    }
                }
                Err(LoadError::NotFound(_)) => {}
                Err(err) => return Err(err.into()),
            }
        }
        let held: HashSet<SessionId> = sessions.iter().map(|session| session.id).collect();
        let bars: HashSet<ButtonBarId> = entities.button_bars.iter().map(|bar| bar.id).collect();
        let mut overrides: Vec<_> = stored
            .overrides
            .into_iter()
            .filter(|entry| held.contains(&entry.session) && bars.contains(&entry.bar))
            .collect();
        overrides.sort_by_key(|entry| entry.session.0);
        Ok(
            (default_bar.is_some() || !overrides.is_empty()).then_some(BarAssignments {
                default_bar,
                overrides,
                schema_version: BarAssignments::SCHEMA_VERSION,
            }),
        )
    }

    /// The settings to export; the stored settings themselves, never the admin policy.
    fn settings(&self, selection: &Selection) -> Result<Option<PortableSettings>> {
        if !selection.settings {
            return Ok(None);
        }
        let access = self.settings.ok_or(ImportError::SettingsUnavailable)?;
        Ok(Some(PortableSettings::of(&access.current()?)))
    }

    /// The default profile of each protocol, for the protocols whose default is exported.
    fn protocol_defaults(&self, entities: &Entities) -> Result<Option<ProtocolDefaults>> {
        let held: HashSet<DefaultPointer> = entities
            .protocol_profiles()
            .into_iter()
            .map(|profile| (profile.protocol(), profile.profile_id()))
            .collect();
        let mut defaults = ProtocolDefaults::default();
        let mut any = false;
        for protocol in ProfileProtocol::ALL {
            if let Some(id) = self.stores.default_profile(protocol)?
                && held.contains(&(protocol, id))
            {
                defaults.set(protocol, Some(id));
                any = true;
            }
        }
        Ok(any.then_some(defaults))
    }

    /// The local credentials and the link entries the export refers to. A link is exported as
    /// the link it is: its source and item ids and its local label, username and tags. Its
    /// secret is never read. The scripts each entry
    /// allows to use it travel with them.
    fn credentials(
        &self,
        sessions: &[Session],
        entities: &Entities,
    ) -> Result<(
        Vec<VaultEntry>,
        Vec<PortableLink>,
        Vec<PortableAllowedScripts>,
    )> {
        let vault = self
            .vault
            .filter(|vault| vault.is_unlocked())
            .ok_or(ImportError::VaultRequired)?;
        let mut refs: Vec<CredentialRef> = Vec::new();
        for session in sessions {
            refs.extend(session.protocol.credential());
            if let Some(ProxyRef::Http { credential, .. } | ProxyRef::Socks { credential, .. }) =
                session.protocol.proxy()
            {
                refs.extend(*credential);
            }
            refs.extend(
                session
                    .protocol
                    .rdp_gateway()
                    .and_then(|gateway| gateway.credential.id()),
            );
            if let Some(ssh) = session.protocol.ssh() {
                refs.extend(
                    ssh.options
                        .forwards
                        .iter()
                        .flatten()
                        .filter_map(PortForwardSpec::socks_credential),
                );
            }
        }
        for profile in entities.protocol_profiles() {
            refs.extend(profile.credentials());
        }
        refs.extend(
            entities
                .settings
                .iter()
                .filter_map(PortableSettings::credential),
        );
        for button in entities.button_bars.iter().flat_map(|bar| &bar.buttons) {
            if let ButtonAction::SendString(text) = &button.action {
                refs.extend(text.credentials());
            }
        }
        refs.sort_by_key(|credential| credential.0);
        refs.dedup();
        let mut entries = Vec::with_capacity(refs.len());
        let mut links = Vec::new();
        let mut summaries = None;
        for credential in refs {
            match vault.entry_origin(credential) {
                Ok(EntryOrigin::Local) => match vault.get_entry(credential) {
                    Ok(entry) => entries.push(entry.into_value()),
                    Err(VaultError::EntryNotFound(_)) => {}
                    Err(err) => return Err(err.into()),
                },
                Ok(EntryOrigin::External(link)) => {
                    // The listing reads the local details without opening any secret.
                    let summaries = match &mut summaries {
                        Some(summaries) => summaries,
                        none => none.insert(vault.list_summaries()?),
                    };
                    let summary = summaries.iter().find(|summary| summary.id == credential);
                    links.push(PortableLink {
                        entry: LinkEntry {
                            id: credential,
                            link,
                            label: summary.and_then(|summary| summary.label.clone()),
                            username: summary
                                .and_then(|summary| summary.username.clone())
                                .map(Secret::new),
                            tags: summary
                                .map(|summary| summary.tags.clone())
                                .unwrap_or_default(),
                            host: summary.and_then(|summary| summary.host.clone()),
                            fields: summary
                                .map(|summary| summary.fields.clone())
                                .unwrap_or_default(),
                        },
                    });
                }
                // A dangling reference has no secret to export.
                Err(VaultError::EntryNotFound(_)) => {}
                Err(err) => return Err(err.into()),
            }
        }
        let mut allowed = Vec::new();
        let exported = entries
            .iter()
            .map(|entry| entry.id)
            .chain(links.iter().map(|link| link.entry.id));
        for credential in exported {
            // A list that cannot be read stops the export rather than dropping the restriction.
            let scripts = vault.allowed_scripts(credential)?;
            if !scripts.is_empty() {
                allowed.push(PortableAllowedScripts {
                    credential,
                    scripts,
                });
            }
        }
        Ok((entries, links, allowed))
    }

    /// The configured sources the exported links use, without how they are unlocked.
    fn credential_sources(&self, links: &[PortableLink]) -> Result<Vec<PortableSource>> {
        let Some(access) = self.sources.filter(|_| !links.is_empty()) else {
            return Ok(Vec::new());
        };
        let used: HashSet<_> = links.iter().map(|link| link.entry.link.source.0).collect();
        let mut sources: Vec<PortableSource> = access
            .current()?
            .sources
            .iter()
            .filter(|source| used.contains(&source.id))
            .map(PortableSource::of)
            .collect();
        sources.sort_by_key(|source| source.id);
        Ok(sources)
    }
}

/// Loads exactly `ids`, sorted by id; a missing id is an error.
fn load<T: StoredEntity>(store: &TypedStore<T>, ids: &[T::Id]) -> Result<Vec<T>> {
    let unique: HashSet<T::Id> = ids.iter().copied().collect();
    let mut items = unique
        .into_iter()
        .map(|id| Ok(store.load(id)?.into_value()))
        .collect::<Result<Vec<T>>>()?;
    items.sort_by_key(|item| T::id_uuid(item.id()));
    Ok(items)
}

/// The `selected` items plus those of `used` that still exist, sorted by id.
fn with_referenced<T: StoredEntity>(
    store: &TypedStore<T>,
    selected: &[T::Id],
    used: impl Iterator<Item = T::Id>,
) -> Result<Vec<T>> {
    let mut items = load(store, selected)?;
    let mut held: HashSet<T::Id> = selected.iter().copied().collect();
    for id in used {
        if !held.insert(id) {
            continue;
        }
        match store.load(id) {
            Ok(item) => items.push(item.into_value()),
            Err(LoadError::NotFound(_)) => {}
            Err(err) => return Err(err.into()),
        }
    }
    items.sort_by_key(|item| T::id_uuid(item.id()));
    Ok(items)
}

/// The sessions and protocol profiles an export holds: the selection and everything each of
/// them reaches. A session reaches its jump-host session and its protocol profile; a profile
/// reaches its jump-host session.
struct Closure<'a> {
    stores: &'a Stores,
    tree: &'a Tree,
    /// A session that names no profile also reaches the default profile of its protocol.
    with_defaults: bool,
    sessions: HashSet<SessionId>,
    profiles: HashSet<ProfileRef>,
    /// The profiles loaded so far, in the vectors of `Entities`.
    entities: Entities,
    pending: Vec<SessionId>,
}

impl<'a> Closure<'a> {
    fn new(stores: &'a Stores, tree: &'a Tree, with_defaults: bool) -> Self {
        Self {
            stores,
            tree,
            with_defaults,
            sessions: HashSet::new(),
            profiles: HashSet::new(),
            entities: Entities::default(),
            pending: Vec::new(),
        }
    }

    /// Adds the session and, once it is in, everything it reaches.
    fn add_session(&mut self, id: SessionId) -> Result<()> {
        self.pending.push(id);
        while let Some(id) = self.pending.pop() {
            let tree = self.tree;
            let Some(session) = tree.sessions.get(&id) else {
                continue;
            };
            if !self.sessions.insert(id) {
                continue;
            }
            if let Some(ProxyRef::Session(jump)) = session.protocol.proxy() {
                self.pending.push(*jump);
            }
            let protocol = ProfileProtocol::of(&session.protocol);
            let named = match session.protocol_profile {
                Some(id) => Some(id),
                None if self.with_defaults => self.stores.default_profile(protocol)?,
                None => None,
            };
            if let Some(id) = named {
                self.add_profile(ProfileRef { protocol, id }, false)?;
            }
        }
        Ok(())
    }

    /// Adds the profile and, once it is in, its jump-host session. A profile that is not stored
    /// (a built-in one, or deleted) is left out unless `required`.
    fn add_profile(&mut self, profile: ProfileRef, required: bool) -> Result<()> {
        if !self.profiles.insert(profile) {
            return Ok(());
        }
        let mut jump = None;
        macro_rules! load_kind {
            ($($field:ident: $ty:ident = $protocol:ident,)*) => {
                match profile.protocol {$(
                    ProfileProtocol::$protocol => match self.stores.$field.load(profile.id) {
                        Ok(loaded) => {
                            let loaded = loaded.into_value();
                            jump = ProfileLinks::jump(&loaded);
                            self.entities.$field.push(loaded);
                        }
                        Err(LoadError::NotFound(_)) if !required => {}
                        Err(err) => return Err(err.into()),
                    },
                )*
                }
            };
        }
        protocol_kinds!(load_kind);
        if let Some(jump) = jump {
            self.add_session(jump)?;
        }
        Ok(())
    }

    /// The exported sessions and the entities holding the exported profiles, sorted by id.
    fn finish(self) -> Result<(Vec<Session>, Entities)> {
        let mut entities = self.entities;
        macro_rules! sort_kind {
            ($($field:ident: $ty:ident = $protocol:ident,)*) => {
                $(entities.$field.sort_by_key(|profile| profile.id.0);)*
            };
        }
        protocol_kinds!(sort_kind);
        let mut sessions: Vec<Session> = self
            .sessions
            .iter()
            .map(|id| self.tree.sessions[id].clone())
            .collect();
        sessions.sort_by_key(|session| session.id.0);
        Ok((sessions, entities))
    }
}

/// Every stored folder and session, for subtree and ancestor resolution.
struct Tree {
    folders: HashMap<FolderId, Folder>,
    sessions: HashMap<SessionId, Session>,
}

impl Tree {
    fn load(stores: &Stores) -> Result<Self> {
        let folders = load(&stores.folders, &stores.folders.list()?)?;
        let sessions = load(&stores.sessions, &stores.sessions.list()?)?;
        Ok(Self {
            folders: folders.into_iter().map(|f| (f.id, f)).collect(),
            sessions: sessions.into_iter().map(|s| (s.id, s)).collect(),
        })
    }

    /// The selected folders and all their descendants.
    fn subtree(&self, selected: &[FolderId]) -> Result<HashSet<FolderId>> {
        let mut children: HashMap<FolderId, Vec<FolderId>> = HashMap::new();
        for folder in self.folders.values() {
            if let Some(parent) = folder.parent {
                children.entry(parent).or_default().push(folder.id);
            }
        }
        let mut subtree = HashSet::new();
        let mut stack = Vec::new();
        for &id in selected {
            if !self.folders.contains_key(&id) {
                return Err(LoadError::NotFound(id.0.to_string()).into());
            }
            stack.push(id);
        }
        while let Some(id) = stack.pop() {
            if subtree.insert(id) {
                stack.extend(children.get(&id).into_iter().flatten().copied());
            }
        }
        Ok(subtree)
    }

    /// The selected sessions and the sessions in `subtree`.
    fn session_ids(
        &self,
        subtree: &HashSet<FolderId>,
        selected: &[SessionId],
    ) -> Result<Vec<SessionId>> {
        let mut ids: Vec<SessionId> = self
            .sessions
            .values()
            .filter(|session| {
                session
                    .folder
                    .is_some_and(|folder| subtree.contains(&folder))
            })
            .map(|session| session.id)
            .collect();
        for &id in selected {
            if !self.sessions.contains_key(&id) {
                return Err(LoadError::NotFound(id.0.to_string()).into());
            }
            ids.push(id);
        }
        Ok(ids)
    }

    /// `subtree` plus the ancestor chain of every exported folder and session.
    fn folders(&self, subtree: HashSet<FolderId>, sessions: &[Session]) -> Vec<Folder> {
        let starts: Vec<FolderId> = subtree
            .iter()
            .copied()
            .chain(sessions.iter().filter_map(|session| session.folder))
            .collect();
        let mut picked = subtree;
        for start in starts {
            let mut seen = HashSet::new();
            let mut current = Some(start);
            while let Some(id) = current {
                let Some(folder) = self.folders.get(&id) else {
                    break;
                };
                if !seen.insert(id) {
                    break;
                }
                picked.insert(id);
                current = folder.parent;
            }
        }
        let mut folders: Vec<Folder> = picked.iter().map(|id| self.folders[id].clone()).collect();
        folders.sort_by_key(|folder| folder.id.0);
        folders
    }
}
