use std::collections::HashMap;
use std::fmt;

use transitus_core::model::ScriptIdentity;
use uuid::Uuid;

use crate::apply::ImportTarget;
use crate::bundle::{ImportBundle, ItemKind, ItemRef};
use crate::error::{ImportError, Result};
use crate::risk::{ImportRisks, RiskChoices, RiskCollector};
use crate::scripts::ScriptChange;
use crate::settings::{SettingChange, SettingKey};

/// A source format Transitus can import. Every importer turns untrusted source bytes into an
/// [`ImportBundle`]; previewing, conflict resolution and the all-or-nothing write are shared
/// ([`ImportPreview`]), so no importer touches storage itself.
pub trait Importer {
    /// Parses one source file. Must be pure, bounded and panic-free on any input (each
    /// implementation is a fuzz target), and must never execute or interpret a field as code.
    fn parse(&self, bytes: &[u8]) -> Result<ImportBundle>;
}

/// A source field an importer had no mapping for. Holds the field's name, never its value.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct UnmappedField {
    /// The source item (session, folder) the field belongs to.
    pub item: String,
    pub field: String,
}

/// How a previewed item relates to the target store.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ItemStatus {
    /// No item with this id exists; it will be added.
    New,
    /// An equal item already exists; it is skipped without asking.
    Identical,
    /// A different item with this id exists; it needs a [`ConflictResolution`].
    Conflict,
}

/// What a preview adds about one item beyond its status.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ItemNote {
    /// A local shell session while an administrator turns local shells off here: it is still
    /// saved, but does not open.
    LocalShellsOff,
}

impl ItemNote {
    pub fn text(self) -> &'static str {
        match self {
            Self::LocalShellsOff => {
                "Local shells are turned off by your administrator; it is imported but will not open"
            }
        }
    }
}

impl fmt::Display for ItemNote {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.text())
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PreviewItem {
    pub item: ItemRef,
    /// Display name; for credentials their label or else their kind, never their value.
    pub name: String,
    pub status: ItemStatus,
    /// Shown beside the item; `None` for most items.
    pub note: Option<ItemNote>,
}

/// What to do with one conflicting item.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ConflictResolution {
    /// Keep the existing item; references to it inside the import point at the existing one.
    Skip,
    /// Import under a new id with [`crate::RENAMED_SUFFIX`] appended to the name, and point
    /// the import's own references at the copy. Not available for credentials, whose id is
    /// their identity (button strings refer to it).
    Rename,
    /// Replace the existing item.
    Overwrite,
}

/// The chosen resolution per conflicting item, with an optional fallback for the rest. A
/// conflict with neither fails the import before anything is written.
#[derive(Clone, Debug, Default)]
pub struct Resolutions {
    each: HashMap<ItemRef, ConflictResolution>,
    otherwise: Option<ConflictResolution>,
}

impl Resolutions {
    pub fn new() -> Self {
        Self::default()
    }

    /// `resolution` for every conflict.
    pub fn all(resolution: ConflictResolution) -> Self {
        Self {
            each: HashMap::new(),
            otherwise: Some(resolution),
        }
    }

    pub fn set(&mut self, item: ItemRef, resolution: ConflictResolution) -> &mut Self {
        self.each.insert(item, resolution);
        self
    }

    pub fn get(&self, item: ItemRef) -> Option<ConflictResolution> {
        self.each.get(&item).copied().or(self.otherwise)
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Renamed {
    pub from: ItemRef,
    pub to: ItemRef,
}

/// What an applied import did.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ImportReport {
    pub added: Vec<ItemRef>,
    pub overwritten: Vec<ItemRef>,
    pub renamed: Vec<Renamed>,
    /// Identical items and conflicts resolved with [`ConflictResolution::Skip`].
    pub skipped: Vec<ItemRef>,
    pub unmapped: Vec<UnmappedField>,
    /// The settings an import changed (see [`ImportPreview::apply_imported_settings`]).
    pub settings_applied: Vec<SettingKey>,
    /// The settings that differ but an administrator manages, so they were left as they are.
    pub settings_locked: Vec<SettingKey>,
    /// The scripts whose choices an import changed.
    pub scripts_applied: Vec<ScriptIdentity>,
    /// Scripts the source holds choices for that are not installed here, so they were skipped.
    pub scripts_missing: Vec<ScriptIdentity>,
    /// Credential sources an import added to the configuration.
    pub sources_added: Vec<Uuid>,
    /// Sources the file holds that differ from the one configured here under the same id; the
    /// configured one was kept.
    pub sources_kept: Vec<Uuid>,
    /// Sources whose paths are not valid on this computer (a file made on another system), so
    /// they were not added.
    pub sources_unusable: Vec<Uuid>,
    /// Items left as they were because the stored entry is of the other kind (a local credential
    /// where the file has a link, or a link where it has a local credential). Also in `skipped`.
    pub kind_conflicts: Vec<ItemRef>,
}

/// A dry run: the bundle checked against the target, listing what would be added, skipped
/// or needs a decision, without writing anything. [`ImportPreview::apply`] performs it.
#[derive(Debug)]
pub struct ImportPreview {
    pub(crate) bundle: ImportBundle,
    items: Vec<PreviewItem>,
    settings: Vec<SettingChange>,
    scripts: Vec<ScriptChange>,
    pub(crate) make_defaults: bool,
    pub(crate) apply_settings: bool,
    pub(crate) apply_scripts: bool,
}

impl ImportPreview {
    /// Leaves out the key files and drive shares on a network path, validates the bundle
    /// (structure, script hooks, vault availability for credentials) and classifies every item
    /// against `target`.
    pub fn new(mut bundle: ImportBundle, target: &ImportTarget<'_>) -> Result<Self> {
        target.leave_out_network_paths(&mut bundle)?;
        let (items, settings, scripts) = target.classify(&bundle)?;
        Ok(Self {
            bundle,
            items,
            settings,
            scripts,
            make_defaults: false,
            apply_settings: false,
            apply_scripts: false,
        })
    }

    /// Every item in write order.
    pub fn items(&self) -> &[PreviewItem] {
        &self.items
    }

    pub fn conflicts(&self) -> impl Iterator<Item = &PreviewItem> {
        self.items
            .iter()
            .filter(|item| item.status == ItemStatus::Conflict)
    }

    pub fn unmapped(&self) -> &[UnmappedField] {
        &self.bundle.unmapped
    }

    /// Adds fields that were left out after the preview was made, so the report lists them too.
    pub fn extend_unmapped(&mut self, fields: impl IntoIterator<Item = UnmappedField>) {
        self.bundle.unmapped.extend(fields);
    }

    /// Whether the source names the profile that was the default of some protocol where it was
    /// made, which [`Self::make_imported_defaults`] can adopt.
    pub fn has_default_profiles(&self) -> bool {
        !self.bundle.entities.default_pointers().is_empty()
    }

    /// Whether [`Self::apply`] makes the imported default profiles the defaults of their
    /// protocols here. Off unless set: they are then ordinary profiles and the defaults stay as
    /// they are.
    pub fn make_imported_defaults(&mut self, on: bool) -> &mut Self {
        self.make_defaults = on;
        self
    }

    /// Every setting the source holds that differs from the one here now, with the old and the
    /// new value; empty when the source has no settings or they all match.
    pub fn settings_changes(&self) -> &[SettingChange] {
        &self.settings
    }

    /// Whether the source holds settings at all.
    pub fn has_settings(&self) -> bool {
        self.bundle.entities.settings.is_some()
    }

    /// Every script the source holds choices for and what an import does with it; empty when
    /// the source has none.
    pub fn script_changes(&self) -> &[ScriptChange] {
        &self.scripts
    }

    /// Whether the source holds script settings at all. They change only on their own opt-in,
    /// [`Self::apply_imported_scripts`].
    pub fn has_script_settings(&self) -> bool {
        self.bundle.entities.script_settings.is_some()
    }

    /// Whether [`Self::apply`] changes the settings listed by [`Self::settings_changes`], except
    /// the ones an administrator manages. Off unless set: the settings stay as they are.
    pub fn apply_imported_settings(&mut self, on: bool) -> &mut Self {
        self.apply_settings = on;
        self
    }

    /// Whether [`Self::apply`] changes the script settings and triggers listed by
    /// [`Self::script_changes`]. Off unless set, since a trigger starts its script on its own.
    pub fn apply_imported_scripts(&mut self, on: bool) -> &mut Self {
        self.apply_scripts = on;
        self
    }

    /// Fails when `items`, `settings` and `scripts`, the target as it is now, are not what this
    /// preview showed. Settings that stay as they are do not count.
    pub(crate) fn check_unchanged(
        &self,
        items: &[PreviewItem],
        settings: &[SettingChange],
        scripts: &[ScriptChange],
    ) -> Result<()> {
        let shown: HashMap<ItemRef, ItemStatus> = self
            .items
            .iter()
            .map(|item| (item.item, item.status))
            .collect();
        for item in items {
            let applied = match item.item.kind {
                ItemKind::Settings => self.apply_settings,
                ItemKind::ScriptSettings => self.apply_scripts,
                _ => true,
            };
            let same = shown.get(&item.item) == Some(&item.status)
                && match item.item.kind {
                    ItemKind::Settings => self.settings == settings,
                    ItemKind::ScriptSettings => self.scripts == scripts,
                    _ => true,
                };
            if applied && !same {
                return Err(ImportError::Changed(item.item));
            }
        }
        Ok(())
    }

    /// What the items the import would write under `choices` send, run, forward, route or share.
    pub fn risks(&self, choices: RiskChoices) -> ImportRisks {
        let written = self
            .items
            .iter()
            .filter(|item| match (item.item.kind, item.status) {
                (_, ItemStatus::Identical) => false,
                (ItemKind::Settings, _) => choices.settings,
                (ItemKind::ScriptSettings, _) => choices.scripts,
                (_, ItemStatus::New) => true,
                (_, ItemStatus::Conflict) => choices.conflicts,
            })
            .map(|item| (item.item, item.name.as_str()))
            .collect();
        RiskCollector::new(
            &self.bundle.entities,
            &self.settings,
            &self.scripts,
            written,
        )
        .collect()
    }
}
