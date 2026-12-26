//! The shared write path of every import. Each file write is atomic (temp file + rename,
//! rotating backup) via the store layer storage, and the import as a whole is all-or-nothing: every
//! write is journaled with its undo, and a failure rolls back the writes before it in
//! reverse order. A process crash mid-import can leave some items written, but never a
//! truncated or corrupt file.

use std::collections::HashSet;

use subtle::{Choice, ConstantTimeEq};
use transitus_core::button_bar::{BarAssignments, ButtonAction, ScriptHooks};
use transitus_core::logging::Secret;
use transitus_core::model::{
    CredentialRef, ProfileProtocol, ProtocolConfig, ProtocolProfileId, ScriptEntry, ScriptIdentity,
    SessionId,
};
use transitus_core::storage::{LoadError, Loaded};
use transitus_vault::{EntryKind, EntryOrigin, LinkEntry, Vault, VaultEntry, VaultError};
use uuid::Uuid;

use crate::bundle::{
    DefaultPointer, Entities, Entity, EntityVisitor, ImportBundle, ItemKind, ItemRef, Renames,
    credential_label, credential_ref, merge_assignments,
};
use crate::error::{ImportError, Result};
use crate::external::SourcesAccess;
use crate::importer::{
    ConflictResolution, ImportPreview, ImportReport, ItemNote, ItemStatus, PreviewItem, Renamed,
    Resolutions,
};
use crate::scripts::{ScriptChange, ScriptConfigAccess, ScriptState, VaultLabels};
use crate::settings::{
    PortableSettings, SettingChange, SettingKey, SettingsAccess, SettingsApplied,
};
use crate::stores::Stores;

/// Where an import goes: the entity stores, the vault for credentials (required only when
/// the bundle has any, and then it must be unlocked), the registered script hooks and, for a
/// bundle that holds settings, the settings.
pub struct ImportTarget<'a> {
    stores: &'a Stores,
    vault: Option<&'a mut Vault>,
    hooks: &'a dyn ScriptHooks,
    settings: Option<&'a dyn SettingsAccess>,
    scripts: Option<&'a dyn ScriptConfigAccess>,
    sources: Option<&'a dyn SourcesAccess>,
    /// Whether local shell sessions open here; when not, the preview notes each one.
    local_shells_allowed: bool,
}

impl<'a> ImportTarget<'a> {
    pub fn new(stores: &'a Stores, hooks: &'a dyn ScriptHooks) -> Self {
        Self {
            stores,
            vault: None,
            hooks,
            settings: None,
            scripts: None,
            sources: None,
            local_shells_allowed: true,
        }
    }

    #[must_use]
    pub fn with_vault(mut self, vault: &'a mut Vault) -> Self {
        self.vault = Some(vault);
        self
    }

    /// Where imported settings are read and applied; without it a bundle that holds settings
    /// is refused.
    #[must_use]
    pub fn with_settings(mut self, settings: &'a dyn SettingsAccess) -> Self {
        self.settings = Some(settings);
        self
    }

    /// Where imported script settings are matched against the installed scripts and written.
    /// Without it a bundle that holds script settings leaves them out: the item is listed as
    /// skipped.
    #[must_use]
    pub fn with_script_settings(mut self, scripts: &'a dyn ScriptConfigAccess) -> Self {
        self.scripts = Some(scripts);
        self
    }

    /// Where imported credential sources are added. Without it a bundle that holds sources
    /// leaves them out; its link entries are still imported.
    #[must_use]
    pub fn with_credential_sources(mut self, sources: &'a dyn SourcesAccess) -> Self {
        self.sources = Some(sources);
        self
    }

    pub(crate) fn stores(&self) -> &Stores {
        self.stores
    }

    /// Whether local shell sessions open on this computer (they do unless set). Local shell
    /// sessions are imported either way; when they do not open, the preview notes each one.
    #[must_use]
    pub fn with_local_shells_allowed(mut self, allowed: bool) -> Self {
        self.local_shells_allowed = allowed;
        self
    }

    /// Removes from `bundle` what would make Transitus contact a network share, and lists it.
    /// What the target already holds stays.
    pub(crate) fn leave_out_network_paths(&self, bundle: &mut ImportBundle) -> Result<()> {
        let held = match self.vault.as_deref() {
            Some(vault) => vault.list_entries()?.into_iter().collect(),
            None => HashSet::new(),
        };
        bundle.without_network_paths(self.stores, &held);
        Ok(())
    }

    /// Validates `bundle` and classifies each item, credentials first, then in write order,
    /// then the bar assignments and the settings; also lists the settings that would change.
    pub(crate) fn classify(
        &self,
        bundle: &ImportBundle,
    ) -> Result<(Vec<PreviewItem>, Vec<SettingChange>, Vec<ScriptChange>)> {
        bundle.validate()?;
        // Same rule as the bar import: a hook nobody registered fails the import rather
        // than becoming a button that does nothing.
        for bar in &bundle.entities.button_bars {
            for button in &bar.buttons {
                if let ButtonAction::RunScriptHook(hook) = &button.action
                    && !self.hooks.is_registered(hook)
                {
                    return Err(ImportError::UnknownHook {
                        bar: bar.name.clone(),
                        hook: hook.clone(),
                    });
                }
            }
        }
        let mut items = Vec::new();
        if !bundle.credentials.is_empty() || !bundle.entities.links.is_empty() {
            let vault = self
                .vault
                .as_deref()
                .filter(|vault| vault.is_unlocked())
                .ok_or(ImportError::VaultRequired)?;
            let credentials = CredentialClassifier {
                vault,
                existing: vault.list_entries()?.into_iter().collect(),
            };
            items.extend(bundle.credentials.iter().map(|entry| PreviewItem {
                item: credential_ref(entry),
                name: credential_label(entry),
                status: credentials.status(entry),
                note: None,
            }));
            items.extend(bundle.entities.links.iter().map(|link| PreviewItem {
                item: link_ref(&link.entry),
                name: link_label(&link.entry),
                status: credentials.link_status(&link.entry),
                note: None,
            }));
        }
        let mut classifier = Classifier {
            entities: &bundle.entities,
            stores: self.stores,
            items,
        };
        Entities::visit_kinds(&mut classifier)?;
        let mut items = classifier.items;
        if !self.local_shells_allowed {
            let local: HashSet<ItemRef> = bundle
                .entities
                .sessions
                .iter()
                .filter(|session| matches!(session.protocol, ProtocolConfig::LocalShell(_)))
                .map(Entity::item)
                .collect();
            for item in items.iter_mut().filter(|item| local.contains(&item.item)) {
                item.note = Some(ItemNote::LocalShellsOff);
            }
        }
        if let Some(incoming) = &bundle.entities.bar_assignments {
            // Judged as if every session of the bundle were written; the apply step knows better.
            let stored = self.stores.assignments()?;
            let merged = merge_assignments(stored.as_ref(), incoming, |_| true);
            let status = if stored.as_ref() == Some(&merged) {
                ItemStatus::Identical
            } else {
                ItemStatus::New
            };
            items.push(PreviewItem {
                item: ItemRef::singleton(ItemKind::BarAssignments),
                name: ItemKind::BarAssignments.to_string(),
                status,
                note: None,
            });
        }
        let mut changes = Vec::new();
        if let Some(incoming) = &bundle.entities.settings {
            let access = self.settings.ok_or(ImportError::SettingsUnavailable)?;
            changes = incoming.changes(&access.current()?, &access.locked()?);
            let status = if changes.iter().any(|change| !change.locked) {
                ItemStatus::New
            } else {
                ItemStatus::Identical
            };
            items.push(PreviewItem {
                item: ItemRef::singleton(ItemKind::Settings),
                name: ItemKind::Settings.to_string(),
                status,
                note: None,
            });
        }
        let mut scripts = Vec::new();
        if let Some(incoming) = &bundle.entities.script_settings {
            let status = match self.scripts {
                Some(access) => {
                    let labels = VaultLabels::of(self.vault.as_deref());
                    scripts = incoming.changes(access, &labels)?;
                    if scripts
                        .iter()
                        .any(|change| change.state == ScriptState::Changed)
                    {
                        ItemStatus::New
                    } else {
                        ItemStatus::Identical
                    }
                }
                None => ItemStatus::Identical,
            };
            items.push(PreviewItem {
                item: ItemRef::singleton(ItemKind::ScriptSettings),
                name: ItemKind::ScriptSettings.to_string(),
                status,
                note: None,
            });
        }
        Ok((items, changes, scripts))
    }
}

/// What [`Journal::write_sources`] did.
#[derive(Default)]
struct SourcesApplied {
    added: Vec<Uuid>,
    kept: Vec<Uuid>,
    unusable: Vec<Uuid>,
}

fn link_ref(entry: &LinkEntry) -> ItemRef {
    ItemRef {
        kind: ItemKind::Credential,
        id: entry.id.0,
    }
}

/// A display name for a link: its label, or else what it is.
fn link_label(entry: &LinkEntry) -> String {
    entry
        .label
        .clone()
        .unwrap_or_else(|| "linked credential".to_owned())
}

/// The link entry stored under `id`, rebuilt from its link and its local details without
/// opening any secret; `None` when the id holds nothing.
fn link_snapshot(vault: &Vault, id: CredentialRef) -> Result<Option<LinkEntry>> {
    let link = match vault.entry_origin(id) {
        Ok(EntryOrigin::External(link)) => link,
        Ok(EntryOrigin::Local) => return Err(VaultError::LocalEntry(id).into()),
        Err(VaultError::EntryNotFound(_)) => return Ok(None),
        Err(err) => return Err(err.into()),
    };
    let mut entry = LinkEntry::new(link);
    entry.id = id;
    let summary = vault
        .list_summaries()?
        .into_iter()
        .find(|summary| summary.id == id);
    if let Some(summary) = summary {
        entry.label = summary.label;
        entry.username = summary.username.map(Secret::new);
        entry.tags = summary.tags;
        entry.host = summary.host;
        entry.fields = summary.fields;
    }
    Ok(Some(entry))
}

/// Classifies incoming credentials against the vault, decrypting one existing entry at a
/// time and dropping it straight after the comparison.
struct CredentialClassifier<'a> {
    vault: &'a Vault,
    existing: HashSet<CredentialRef>,
}

impl CredentialClassifier<'_> {
    fn status(&self, incoming: &VaultEntry) -> ItemStatus {
        if !self.existing.contains(&incoming.id) {
            return ItemStatus::New;
        }
        // An entry that cannot be read is not known to match, so it needs a resolution. A link
        // is never the same as an entry holding its own secret.
        match self.vault.entry_origin(incoming.id) {
            Ok(EntryOrigin::Local) => match self.vault.get_entry(incoming.id) {
                Ok(loaded) if loaded.value().kind.same_content(&incoming.kind) => {
                    ItemStatus::Identical
                }
                _ => ItemStatus::Conflict,
            },
            _ => ItemStatus::Conflict,
        }
    }

    /// A link is the same when it points at the same item of the same source; its local label,
    /// username and tags are not compared, as for any credential.
    fn link_status(&self, incoming: &LinkEntry) -> ItemStatus {
        if !self.existing.contains(&incoming.id) {
            return ItemStatus::New;
        }
        match self.vault.entry_origin(incoming.id) {
            Ok(EntryOrigin::External(link)) if link == incoming.link => ItemStatus::Identical,
            _ => ItemStatus::Conflict,
        }
    }
}

trait SameContent {
    fn same_content(&self, other: &Self) -> bool;
}

impl SameContent for EntryKind {
    /// Secret bytes are compared in constant time and every part is compared even after a
    /// mismatch, so timing does not reveal which part differs.
    fn same_content(&self, other: &Self) -> bool {
        match (self, other) {
            (Self::Password(a), Self::Password(b)) => a
                .expose_secret()
                .as_bytes()
                .ct_eq(b.expose_secret().as_bytes())
                .into(),
            (
                Self::SshKey {
                    private_key: key_a,
                    passphrase: phrase_a,
                },
                Self::SshKey {
                    private_key: key_b,
                    passphrase: phrase_b,
                },
            ) => {
                let keys = key_a.expose_secret().ct_eq(key_b.expose_secret());
                let phrases = match (phrase_a, phrase_b) {
                    (None, None) => Choice::from(1),
                    (Some(a), Some(b)) => a
                        .expose_secret()
                        .as_bytes()
                        .ct_eq(b.expose_secret().as_bytes()),
                    _ => Choice::from(0),
                };
                (keys & phrases).into()
            }
            (Self::KeyFileRef(a), Self::KeyFileRef(b)) => a == b,
            _ => false,
        }
    }
}

struct Classifier<'a> {
    entities: &'a Entities,
    stores: &'a Stores,
    items: Vec<PreviewItem>,
}

impl EntityVisitor for Classifier<'_> {
    fn visit<T: Entity>(&mut self) -> Result<()> {
        let store = T::store(self.stores);
        for item in T::all(self.entities) {
            let status = match store.load(item.id()) {
                Ok(existing) if existing.value() == item => ItemStatus::Identical,
                Err(LoadError::NotFound(_)) => ItemStatus::New,
                // Overwriting a file of a newer version fails when the import writes it.
                Ok(_) | Err(LoadError::CorruptNoBackup { .. } | LoadError::NewerVersion { .. }) => {
                    ItemStatus::Conflict
                }
            };
            self.items.push(PreviewItem {
                item: item.item(),
                name: item.label(),
                status,
                note: None,
            });
        }
        Ok(())
    }
}

impl ImportPreview {
    /// Writes the import. The target is classified again first: when that differs from what the
    /// preview showed, the import is refused, so nothing is written that nobody saw. Every conflict
    /// needs a resolution and nothing is written unless all of them have one.
    pub fn apply(
        self,
        resolutions: &Resolutions,
        target: &mut ImportTarget<'_>,
    ) -> Result<ImportReport> {
        let (items, settings, script_changes) = target.classify(&self.bundle)?;
        self.check_unchanged(&items, &settings, &script_changes)?;
        let mut bundle = self.bundle;
        let make_defaults = self.make_defaults;
        let apply_settings = self.apply_settings;
        let apply_scripts = self.apply_scripts;
        let mut report = ImportReport {
            unmapped: std::mem::take(&mut bundle.unmapped),
            ..ImportReport::default()
        };
        let mut renames = Renames::default();
        let mut writes = HashSet::new();
        for preview in &items {
            let item = preview.item;
            match preview.status {
                ItemStatus::New
                    if (item.kind == ItemKind::Settings && !apply_settings)
                        || (item.kind == ItemKind::ScriptSettings && !apply_scripts) =>
                {
                    report.skipped.push(item);
                }
                ItemStatus::New => {
                    writes.insert(item);
                    report.added.push(item);
                }
                ItemStatus::Identical => report.skipped.push(item),
                ItemStatus::Conflict => {
                    match resolutions.get(item).ok_or(ImportError::Unresolved(item))? {
                        ConflictResolution::Skip => report.skipped.push(item),
                        ConflictResolution::Overwrite => {
                            writes.insert(item);
                            report.overwritten.push(item);
                        }
                        ConflictResolution::Rename if item.kind == ItemKind::Credential => {
                            return Err(ImportError::CannotRename(item));
                        }
                        ConflictResolution::Rename => {
                            let to = ItemRef {
                                kind: item.kind,
                                id: Uuid::new_v4(),
                            };
                            renames.insert(item, to.id);
                            writes.insert(to);
                            report.renamed.push(Renamed { from: item, to });
                        }
                    }
                }
            }
        }
        bundle.entities.apply_renames(&renames);
        let defaults = if make_defaults {
            bundle.entities.default_pointers()
        } else {
            Vec::new()
        };

        let mut journal = Journal::default();
        match journal.write(&bundle, &writes, &defaults, target) {
            Ok(()) => {
                if let Some(applied) = journal.settings.take() {
                    report.settings_applied = applied.applied;
                    report.settings_locked = applied.locked;
                }
                if let Some(applied) = journal.sources.take() {
                    report.sources_added = applied.added;
                    report.sources_kept = applied.kept;
                    report.sources_unusable = applied.unusable;
                }
                for item in std::mem::take(&mut journal.kind_conflicts) {
                    report.overwritten.retain(|written| *written != item);
                    report.skipped.push(item);
                    report.kind_conflicts.push(item);
                }
                report.scripts_applied = journal
                    .scripts
                    .take()
                    .into_iter()
                    .flatten()
                    .filter(|change| change.state == ScriptState::Changed)
                    .map(|change| change.id)
                    .collect();
                report.scripts_missing = script_changes
                    .into_iter()
                    .filter(|change| change.state == ScriptState::Missing)
                    .map(|change| change.id)
                    .collect();
                tracing::info!(
                    added = report.added.len(),
                    overwritten = report.overwritten.len(),
                    renamed = report.renamed.len(),
                    skipped = report.skipped.len(),
                    "import applied"
                );
                Ok(report)
            }
            Err(cause) => Err(journal.roll_back(cause, target)),
        }
    }
}

type EntityUndo = Box<dyn FnOnce(&Stores) -> Result<()>>;

/// How to reverse one completed write.
enum Undo {
    Entity(EntityUndo),
    Credential {
        id: CredentialRef,
        previous: Option<VaultEntry>,
    },
    /// The scripts a vault entry allowed before the import replaced them.
    AllowedScripts {
        id: CredentialRef,
        previous: Vec<ScriptIdentity>,
    },
    /// The default pointer of a protocol before the import moved it.
    Default {
        protocol: ProfileProtocol,
        previous: Option<ProtocolProfileId>,
    },
    /// The bar assignments as they were; `None` when no file existed.
    Assignments(Option<BarAssignments>),
    /// The settings an import changed, as they were.
    Settings {
        previous: PortableSettings,
        keys: Vec<SettingKey>,
    },
    /// A link entry as it was; `None` when the id held nothing.
    Link {
        id: CredentialRef,
        previous: Option<LinkEntry>,
    },
    /// Sources an import added, which an undo removes again.
    Sources {
        added: Vec<Uuid>,
    },
    /// The choices of one script as they were.
    Script {
        id: ScriptIdentity,
        previous: ScriptEntry,
    },
}

/// Completed writes in order, each with its undo.
#[derive(Default)]
struct Journal {
    done: Vec<(ItemRef, Undo)>,
    /// What the settings write did, once it has run.
    settings: Option<SettingsApplied>,
    /// What the script settings write found, once it has run.
    scripts: Option<Vec<ScriptChange>>,
    /// What the sources write did, once it has run.
    sources: Option<SourcesApplied>,
    /// Items not written because the stored entry is of the other kind.
    kind_conflicts: Vec<ItemRef>,
}

impl Journal {
    /// Credentials first, then entities in [`Entities::visit_kinds`] order, so nothing
    /// written ever refers to an item not yet written, and last the default pointers.
    fn write(
        &mut self,
        bundle: &ImportBundle,
        writes: &HashSet<ItemRef>,
        defaults: &[DefaultPointer],
        target: &mut ImportTarget<'_>,
    ) -> Result<()> {
        self.write_sources(bundle, target)?;
        for entry in &bundle.credentials {
            let item = credential_ref(entry);
            if !writes.contains(&item) {
                continue;
            }
            let vault = target
                .vault
                .as_deref_mut()
                .ok_or(ImportError::VaultRequired)?;
            let previous = match vault.entry_origin(entry.id) {
                Ok(EntryOrigin::Local) => Some(vault.get_entry(entry.id)?.into_value()),
                Ok(EntryOrigin::External(_)) => {
                    self.kind_conflicts.push(item);
                    continue;
                }
                Err(VaultError::EntryNotFound(_)) => None,
                Err(err) => return Err(err.into()),
            };
            vault.put_entry(entry)?;
            self.done.push((
                item,
                Undo::Credential {
                    id: entry.id,
                    previous,
                },
            ));
            self.write_allowed_scripts(item, vault, entry.id, bundle)?;
        }
        for link in &bundle.entities.links {
            let entry = &link.entry;
            let item = link_ref(entry);
            if !writes.contains(&item) {
                continue;
            }
            let vault = target
                .vault
                .as_deref_mut()
                .ok_or(ImportError::VaultRequired)?;
            if matches!(vault.entry_origin(entry.id), Ok(EntryOrigin::Local)) {
                self.kind_conflicts.push(item);
                continue;
            }
            let previous = link_snapshot(vault, entry.id)?;
            vault.put_link(entry)?;
            self.done.push((
                item,
                Undo::Link {
                    id: entry.id,
                    previous,
                },
            ));
            self.write_allowed_scripts(item, vault, entry.id, bundle)?;
        }
        Entities::visit_kinds(&mut EntityWriter {
            journal: self,
            stores: target.stores,
            entities: &bundle.entities,
            writes,
        })?;
        self.write_assignments(bundle, writes, target.stores)?;
        for &(protocol, id) in defaults {
            let previous = target.stores.default_profile(protocol)?;
            target.stores.set_default_profile(protocol, Some(id))?;
            let item = ItemRef {
                kind: ItemKind::ProtocolProfile,
                id: id.0,
            };
            self.done.push((item, Undo::Default { protocol, previous }));
        }
        self.write_settings(bundle, writes, target)?;
        self.write_scripts(bundle, writes, target)
    }

    /// Gives the entry `id` the scripts the bundle lists as allowed to use it, replacing the list
    /// it had; an entry the bundle lists none for keeps its own.
    fn write_allowed_scripts(
        &mut self,
        item: ItemRef,
        vault: &mut Vault,
        id: CredentialRef,
        bundle: &ImportBundle,
    ) -> Result<()> {
        let Some(incoming) = bundle
            .entities
            .allowed_scripts
            .iter()
            .find(|allowed| allowed.credential == id)
        else {
            return Ok(());
        };
        let previous = vault.allowed_scripts(id)?;
        vault.set_allowed_scripts(id, &incoming.scripts)?;
        self.done
            .push((item, Undo::AllowedScripts { id, previous }));
        Ok(())
    }

    /// Adds the imported credential sources the target does not have yet. A source id that is
    /// already configured keeps the local source: its settings are the user's, and the links
    /// that name it keep working. Nothing is unlocked or contacted, so a source whose files do
    /// not exist here is added all the same; one whose paths are not valid here is reported and
    /// left out.
    fn write_sources(&mut self, bundle: &ImportBundle, target: &ImportTarget<'_>) -> Result<()> {
        let incoming = &bundle.entities.credential_sources;
        let Some(access) = target.sources.filter(|_| !incoming.is_empty()) else {
            return Ok(());
        };
        let mut applied = SourcesApplied::default();
        access.update(&mut |config| {
            applied = SourcesApplied::default();
            for source in incoming {
                match config.get(source.id) {
                    None if !source.usable_here() => applied.unusable.push(source.id),
                    None => {
                        config.sources.push(source.clone().into_config());
                        applied.added.push(source.id);
                    }
                    Some(existing) if source.same_as(existing) => {}
                    Some(_) => applied.kept.push(source.id),
                }
            }
        })?;
        if !applied.added.is_empty() {
            let added = applied.added.clone();
            self.done.push((
                ItemRef::singleton(ItemKind::Credential),
                Undo::Sources { added },
            ));
        }
        self.sources = Some(applied);
        Ok(())
    }

    /// Merges the imported bar assignments into the stored ones, under the store's lock.
    fn write_assignments(
        &mut self,
        bundle: &ImportBundle,
        writes: &HashSet<ItemRef>,
        stores: &Stores,
    ) -> Result<()> {
        let item = ItemRef::singleton(ItemKind::BarAssignments);
        let Some(incoming) = bundle
            .entities
            .bar_assignments
            .as_ref()
            .filter(|_| writes.contains(&item))
        else {
            return Ok(());
        };
        let written = |session: SessionId| {
            writes.contains(&ItemRef {
                kind: ItemKind::Session,
                id: session.0,
            })
        };
        let previous = stores
            .bar_assignments
            .update::<_, ImportError, _>(|stored| {
                let stored = stored.map(Loaded::into_value);
                Ok((
                    merge_assignments(stored.as_ref(), incoming, written),
                    stored,
                ))
            })?;
        self.done.push((item, Undo::Assignments(previous)));
        Ok(())
    }

    /// Applies the imported settings that no administrator manages, under the settings lock.
    fn write_settings(
        &mut self,
        bundle: &ImportBundle,
        writes: &HashSet<ItemRef>,
        target: &ImportTarget<'_>,
    ) -> Result<()> {
        let item = ItemRef::singleton(ItemKind::Settings);
        let Some(incoming) = bundle
            .entities
            .settings
            .as_ref()
            .filter(|_| writes.contains(&item))
        else {
            return Ok(());
        };
        let access = target.settings.ok_or(ImportError::SettingsUnavailable)?;
        let locked = access.locked()?;
        let mut previous = None;
        let mut applied = SettingsApplied::default();
        access.update(&mut |user| {
            previous = Some(PortableSettings::of(user));
            applied = incoming.apply_to(user, &locked);
        })?;
        if let Some(previous) = previous {
            let keys = applied.applied.clone();
            self.done.push((item, Undo::Settings { previous, keys }));
        }
        self.settings = Some(applied);
        Ok(())
    }

    /// Applies the imported choices of the scripts that are installed here.
    fn write_scripts(
        &mut self,
        bundle: &ImportBundle,
        writes: &HashSet<ItemRef>,
        target: &ImportTarget<'_>,
    ) -> Result<()> {
        let item = ItemRef::singleton(ItemKind::ScriptSettings);
        let (Some(incoming), Some(access)) =
            (bundle.entities.script_settings.as_ref(), target.scripts)
        else {
            return Ok(());
        };
        if !writes.contains(&item) {
            return Ok(());
        }
        let mut written = Vec::new();
        let labels = VaultLabels::of(target.vault.as_deref());
        let result = incoming.apply(access, &labels, &mut written);
        for (id, previous) in written {
            self.done.push((item, Undo::Script { id, previous }));
        }
        self.scripts = Some(result?);
        Ok(())
    }

    /// Reverses every completed write, newest first, and reports what could not be undone.
    fn roll_back(self, cause: ImportError, target: &mut ImportTarget<'_>) -> ImportError {
        let mut remaining = Vec::new();
        for (item, undo) in self.done.into_iter().rev() {
            let undone = match undo {
                Undo::Entity(undo) => undo(target.stores),
                Undo::Credential { id, previous } => match target.vault.as_deref_mut() {
                    Some(vault) => match &previous {
                        Some(entry) => vault.put_entry(entry),
                        None => vault.delete_entry(id),
                    }
                    .map_err(ImportError::from),
                    None => Err(ImportError::VaultRequired),
                },
                Undo::AllowedScripts { id, previous } => match target.vault.as_deref_mut() {
                    Some(vault) => vault
                        .set_allowed_scripts(id, &previous)
                        .map_err(ImportError::from),
                    None => Err(ImportError::VaultRequired),
                },
                Undo::Default { protocol, previous } => {
                    target.stores.set_default_profile(protocol, previous)
                }
                Undo::Assignments(previous) => target
                    .stores
                    .bar_assignments
                    .save(&previous.unwrap_or_else(BarAssignments::new))
                    .map_err(ImportError::from),
                Undo::Settings { previous, keys } => match target.settings {
                    Some(access) => access.update(&mut |user| previous.write_keys(&keys, user)),
                    None => Err(ImportError::SettingsUnavailable),
                },
                Undo::Link { id, previous } => match target.vault.as_deref_mut() {
                    Some(vault) => match &previous {
                        Some(entry) => vault.put_link(entry),
                        None => vault.delete_entry(id),
                    }
                    .map_err(ImportError::from),
                    None => Err(ImportError::VaultRequired),
                },
                Undo::Sources { added } => match target.sources {
                    Some(access) => access
                        .update(&mut |config| config.sources.retain(|s| !added.contains(&s.id))),
                    None => Err(ImportError::SettingsUnavailable),
                },
                Undo::Script { id, previous } => match target.scripts {
                    Some(access) => access.update(&id, &mut |entry| *entry = previous.clone()),
                    None => Err(ImportError::SettingsUnavailable),
                },
            };
            if undone.is_err() {
                remaining.push(item);
            }
        }
        if remaining.is_empty() {
            tracing::warn!("import failed; every change was rolled back");
            ImportError::Aborted(Box::new(cause))
        } else {
            tracing::error!(
                remaining = remaining.len(),
                "import failed and could not be fully rolled back"
            );
            ImportError::RollbackIncomplete {
                cause: Box::new(cause),
                remaining,
            }
        }
    }
}

struct EntityWriter<'a> {
    journal: &'a mut Journal,
    stores: &'a Stores,
    entities: &'a Entities,
    writes: &'a HashSet<ItemRef>,
}

impl EntityVisitor for EntityWriter<'_> {
    fn visit<T: Entity>(&mut self) -> Result<()> {
        let store = T::store(self.stores);
        for item in T::all(self.entities) {
            if !self.writes.contains(&item.item()) {
                continue;
            }
            let id = item.id();
            let previous = match store.load(id) {
                Ok(loaded) => Some(loaded.into_value()),
                Err(LoadError::NotFound(_)) => None,
                Err(err) => return Err(err.into()),
            };
            store.save(item)?;
            let undo: EntityUndo = match previous {
                Some(previous) => Box::new(move |stores| Ok(T::store(stores).save(&previous)?)),
                None => Box::new(move |stores| Ok(T::store(stores).delete(id)?)),
            };
            self.journal.done.push((item.item(), Undo::Entity(undo)));
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use transitus_core::button_bar::NoScriptEngine;
    use transitus_core::settings::{LockedFields, LogLevel, ThemeChoice, UserSettings};

    use super::*;
    use crate::bundle::Entities;
    use crate::settings::SettingsFolder;

    #[test]
    fn rolling_back_the_settings_write_restores_exactly_the_keys_it_applied() {
        let dir = tempfile::tempdir().expect("tempdir");
        let stores = Stores::open(&dir.path().join("data"), 3).expect("stores");
        let defaults = UserSettings::default();
        let folder = SettingsFolder::new(&dir.path().join("config")).with_locked(LockedFields {
            theme: true,
            ..LockedFields::default()
        });
        let incoming = UserSettings {
            theme: ThemeChoice::Light,
            tooltip_delay_ms: defaults.tooltip_delay_ms + 250,
            update_checks: !defaults.update_checks,
            ..UserSettings::default()
        };
        let bundle = ImportBundle {
            entities: Entities {
                settings: Some(PortableSettings::of(&incoming)),
                ..Entities::default()
            },
            ..ImportBundle::default()
        };
        let writes = HashSet::from([ItemRef::singleton(ItemKind::Settings)]);
        let mut target = ImportTarget::new(&stores, &NoScriptEngine).with_settings(&folder);

        let mut journal = Journal::default();
        journal
            .write_settings(&bundle, &writes, &target)
            .expect("settings write");
        let applied = folder.current().expect("settings");
        assert_eq!(applied.tooltip_delay_ms, incoming.tooltip_delay_ms);
        assert_eq!(applied.update_checks, incoming.update_checks);
        assert_eq!(applied.theme, defaults.theme, "a locked key is not applied");

        // A setting the import never applied changes afterwards; the undo must not touch it.
        folder
            .update(&mut |user| user.log_level = LogLevel::Trace)
            .expect("later change");
        let error = journal.roll_back(ImportError::SettingsUnavailable, &mut target);

        assert!(matches!(error, ImportError::Aborted(_)), "{error:?}");
        let restored = folder.current().expect("settings");
        assert_eq!(restored.tooltip_delay_ms, defaults.tooltip_delay_ms);
        assert_eq!(restored.update_checks, defaults.update_checks);
        assert_eq!(restored.log_level, LogLevel::Trace);
    }
}
