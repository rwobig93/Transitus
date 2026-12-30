//! The script settings a native export carries and how an import applies them.
//!
//! [`PortableScripts`] holds, per library or built-in script, the choices kept in
//! `script-settings.toml`: when to ask, where the result shows, parameter defaults and the
//! automatic-run triggers. A secret binding is never carried: it names a script secret of the
//! vault on this computer, the vault's secrets are not part of this category, and binding a
//! parameter to a same-named secret of another computer would hand that secret to the script
//! unasked. Scripts outside the library (`file:` identities) are left out as well, since a path
//! means nothing on another computer.
//!
//! An import matches scripts by identity, skips the ones that are not installed here and lists
//! them, and replaces the remaining choices of each script that is installed. Secret bindings
//! already set here stay.
//!
//! Defaults scoped to a session or protocol profile travel with the id of the session or
//! profile, as a trigger's sessions do: an import keeps the ids of the sessions and profiles it
//! adds. A scope of the file replaces the defaults of the same scope here; scopes here that the
//! file does not hold stay.
//!
//! A default read from a vault entry field travels as the entry's label and the field's name
//! ([`PortableVaultField`]), never the entry's id or any value; an export made while the vault
//! is locked, or of an entry without a label, leaves it out. An import finds the entry here by
//! its label ([`VaultLabels`]); when no entry or several have it, the parameter is imported
//! without it and listed in [`ScriptChange::vault_unmatched`].

use std::collections::BTreeMap;

use serde::{Deserialize, Serialize};
use transitus_core::model::{
    AskSetting, CredentialRef, DefaultValue, ParamOverride, ScopeTarget, ScriptEntry,
    ScriptIdentity, ScriptResultWindow, ScriptScope, ScriptSettings, ScriptSettingsError,
    ScriptTriggers, VaultField, VaultRef,
};
use transitus_vault::Vault;

use crate::error::{ImportError, Result};

/// Tells whether a script is installed on this computer.
pub trait ScriptCatalog {
    /// Whether the library or built-in script `id` exists here.
    fn contains(&self, id: &ScriptIdentity) -> bool;
}

/// Where an export reads the script choices and an import changes them.
pub trait ScriptConfigAccess {
    /// Whether the script `id` is installed here.
    fn exists(&self, id: &ScriptIdentity) -> bool;

    /// The stored choices; an unreadable file is an error, so an import never overwrites it.
    fn current(&self) -> Result<BTreeMap<ScriptIdentity, ScriptEntry>>;

    /// Changes the choices of one script in one locked read-modify-write.
    fn update(&self, id: &ScriptIdentity, change: &mut dyn FnMut(&mut ScriptEntry)) -> Result<()>;
}

/// The script settings file of one config folder.
pub struct ScriptConfigFolder<'a> {
    settings: ScriptSettings,
    catalog: &'a dyn ScriptCatalog,
}

impl<'a> ScriptConfigFolder<'a> {
    pub fn new(config_dir: &std::path::Path, catalog: &'a dyn ScriptCatalog) -> Self {
        Self {
            settings: ScriptSettings::in_config_dir(config_dir),
            catalog,
        }
    }
}

impl ScriptConfigAccess for ScriptConfigFolder<'_> {
    fn exists(&self, id: &ScriptIdentity) -> bool {
        !id.is_file() && self.catalog.contains(id)
    }

    fn current(&self) -> Result<BTreeMap<ScriptIdentity, ScriptEntry>> {
        let loaded = self.settings.load();
        match loaded.entries() {
            Ok(entries) => Ok(entries.clone()),
            Err(problem) => Err(ImportError::Invalid(format!(
                "{}: {problem}",
                self.settings.file().display()
            ))),
        }
    }

    fn update(&self, id: &ScriptIdentity, change: &mut dyn FnMut(&mut ScriptEntry)) -> Result<()> {
        self.settings
            .update(id, change)
            .map_err(|err: ScriptSettingsError| ImportError::Invalid(err.to_string()))
    }
}

/// The vault entries by label, which name the entries vault-bound defaults read in an export
/// (never an id or a value). Read from an unlocked vault; without one no binding is exported
/// and none is matched on import.
#[derive(Clone, Debug, Default)]
pub struct VaultLabels {
    labels: Vec<(CredentialRef, String)>,
}

impl VaultLabels {
    /// The labels of `vault` while it is unlocked; none otherwise.
    pub fn of(vault: Option<&Vault>) -> Self {
        let labels = vault
            .filter(|vault| vault.is_unlocked())
            .and_then(|vault| vault.list_labels().ok())
            .unwrap_or_default()
            .into_iter()
            .filter_map(|(id, label)| Some((id, label?)))
            .collect();
        Self { labels }
    }

    /// The labels given, for tests and callers that list them themselves.
    pub fn from_labels(labels: Vec<(CredentialRef, String)>) -> Self {
        Self { labels }
    }

    fn label(&self, entry: CredentialRef) -> Option<&str> {
        self.labels
            .iter()
            .find(|(id, _)| *id == entry)
            .map(|(_, label)| label.as_str())
    }

    /// The one entry labelled `label`; none when no entry or several have it.
    fn find(&self, label: &str) -> Option<CredentialRef> {
        let mut found = self.labels.iter().filter(|(_, held)| held == label);
        match (found.next(), found.next()) {
            (Some((id, _)), None) => Some(*id),
            _ => None,
        }
    }
}

/// A default read from a vault entry field, as an export carries it: the entry by its label.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PortableVaultField {
    pub entry: String,
    pub field: VaultField,
}

/// One parameter default: a value, or a vault entry field to read it from. A parameter that
/// only has a secret binding is not carried, nor a vault binding whose entry has no label.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PortableParameter {
    pub name: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub default: Option<DefaultValue>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub vault: Option<PortableVaultField>,
}

impl PortableParameter {
    /// The parameters of `params` that have a default or a vault field `labels` names, without
    /// their secret bindings.
    fn all_of(params: &[ParamOverride], labels: &VaultLabels) -> Vec<Self> {
        params
            .iter()
            .filter_map(|param| {
                let vault = param.vault.as_ref().and_then(|vault| {
                    Some(PortableVaultField {
                        entry: labels.label(vault.entry)?.to_owned(),
                        field: vault.field.clone(),
                    })
                });
                (param.default.is_some() || vault.is_some()).then(|| Self {
                    name: param.name.clone(),
                    default: param.default.clone(),
                    vault,
                })
            })
            .collect()
    }

    /// The choices as the settings file holds them; a vault field whose entry `labels` does not
    /// find here is left out.
    fn as_override(&self, labels: &VaultLabels) -> ParamOverride {
        ParamOverride {
            name: self.name.clone(),
            default: self.default.clone(),
            secret: None,
            vault: self.vault.as_ref().and_then(|vault| {
                Some(VaultRef {
                    entry: labels.find(&vault.entry)?,
                    field: vault.field.clone(),
                })
            }),
        }
    }

    /// Whether the parameter reads a vault entry `labels` does not find here.
    fn unmatched(&self, labels: &VaultLabels) -> bool {
        self.vault
            .as_ref()
            .is_some_and(|vault| labels.find(&vault.entry).is_none())
    }

    /// Why the file's parameter cannot be taken: it needs exactly one of a default and a vault
    /// field.
    fn problem(&self) -> Option<String> {
        (self.default.is_some() == self.vault.is_some()).then(|| {
            format!(
                "`{}` needs either a default or a vault field, not both or neither",
                self.name
            )
        })
    }
}

/// The defaults for the runs on one session or protocol profile, by its id. Like the script's
/// own, a scoped parameter carries only its default or vault field.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PortableScope {
    pub target: ScopeTarget,
    pub parameters: Vec<PortableParameter>,
}

impl PortableScope {
    fn of(scope: &ScriptScope, labels: &VaultLabels) -> Option<Self> {
        let parameters = PortableParameter::all_of(&scope.parameters, labels);
        (!parameters.is_empty()).then_some(Self {
            target: scope.target,
            parameters,
        })
    }

    fn as_scope(&self, labels: &VaultLabels) -> ScriptScope {
        let mut scope = ScriptScope {
            target: self.target,
            parameters: self
                .parameters
                .iter()
                .map(|param| param.as_override(labels))
                .collect(),
        };
        scope.parameters.retain(|param| !param.is_empty());
        scope
    }
}

/// The choices for one script. There is deliberately no field for a secret binding.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PortableScript {
    pub id: ScriptIdentity,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ask: Option<AskSetting>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub result_window: Option<ScriptResultWindow>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub parameters: Vec<PortableParameter>,
    /// Triggers that do not read are neither exported nor taken from a file.
    #[serde(default, skip_serializing_if = "ScriptTriggers::is_empty")]
    pub triggers: ScriptTriggers,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub scopes: Vec<PortableScope>,
}

impl PortableScript {
    fn of(id: &ScriptIdentity, entry: &ScriptEntry, labels: &VaultLabels) -> Option<Self> {
        let script = Self {
            id: id.clone(),
            ask: entry.ask,
            result_window: entry.result_window,
            parameters: PortableParameter::all_of(&entry.parameters, labels),
            triggers: ScriptTriggers::new(entry.triggers.specs().to_vec()),
            scopes: entry
                .scopes
                .iter()
                .filter_map(|scope| PortableScope::of(scope, labels))
                .collect(),
        };
        (!script.is_empty()).then_some(script)
    }

    fn is_empty(&self) -> bool {
        self.ask.is_none()
            && self.result_window.is_none()
            && self.parameters.is_empty()
            && self.triggers.is_empty()
            && self.scopes.is_empty()
    }

    /// The choices as the settings file would hold them with no secret binding and no vault
    /// field (their entries are matched only on import). A scope listed twice stays twice, so
    /// the limits check refuses it.
    fn as_entry(&self) -> ScriptEntry {
        let none = VaultLabels::default();
        let mut entry = ScriptEntry {
            ask: self.ask,
            result_window: self.result_window,
            triggers: self.triggers.clone(),
            scopes: self
                .scopes
                .iter()
                .map(|scope| scope.as_scope(&none))
                .collect(),
            ..ScriptEntry::default()
        };
        for param in &self.parameters {
            entry.parameter_mut(&param.name).default = param.default.clone();
        }
        entry
    }

    /// The scopes of the file that add defaults here or replace other ones.
    fn scopes_added(&self, current: &ScriptEntry, labels: &VaultLabels) -> usize {
        self.scopes
            .iter()
            .filter(|scope| {
                let incoming = scope.as_scope(labels);
                current.scope(scope.target) != Some(&incoming) && !incoming.is_empty()
            })
            .count()
    }

    /// The parameters, of the script or of a scope, whose vault entry `labels` does not find
    /// here, once each in file order.
    fn vault_unmatched(&self, labels: &VaultLabels) -> Vec<String> {
        let mut names: Vec<String> = Vec::new();
        let params = self
            .parameters
            .iter()
            .chain(self.scopes.iter().flat_map(|scope| &scope.parameters));
        for param in params.filter(|param| param.unmatched(labels)) {
            if !names.contains(&param.name) {
                names.push(param.name.clone());
            }
        }
        names
    }

    /// `current` with this script's choices in place of its own: the ask, result window,
    /// defaults, vault fields and triggers, and the defaults of each scope the file holds. A
    /// vault field reads the entry `labels` finds by its label; one it does not find is left
    /// out. Secret bindings and the scopes the file does not hold stay. A trigger that cannot be
    /// read is not taken, and the ones kept here stay. The current triggers stay (the second value
    /// is then `true`) when the file holds only triggers that cannot be read, when the ones of the
    /// file break the limits, or when the current ones do and the file's differ: only the user
    /// removes them, and undo could not write them back.
    fn over(&self, current: &ScriptEntry, labels: &VaultLabels) -> (ScriptEntry, bool) {
        let mut entry = current.clone();
        entry.ask = self.ask;
        entry.result_window = self.result_window;
        for param in &mut entry.parameters {
            param.default = None;
            param.vault = None;
        }
        for param in &self.parameters {
            let incoming = param.as_override(labels);
            let chosen = entry.parameter_mut(&param.name);
            chosen.default = incoming.default;
            chosen.vault = incoming.vault;
        }
        entry.parameters.retain(|param| !param.is_empty());
        for scope in &self.scopes {
            *entry.scope_mut(scope.target) = scope.as_scope(labels);
        }
        entry.scopes.retain(|scope| !scope.is_empty());
        if self.triggers.specs() == current.triggers.specs() {
            return (entry, false);
        }
        let triggers = self.triggers.readable();
        let dropped = (triggers.is_empty() && self.triggers.unread_count() > 0)
            || triggers.validate().is_err()
            || (triggers.specs() != current.triggers.specs()
                && current.triggers.validate().is_err());
        if !dropped {
            entry.triggers = current.triggers.with_specs(triggers.specs().to_vec());
        }
        (entry, dropped)
    }
}

/// What an import does with one script.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ScriptState {
    /// The script is installed and its choices differ.
    Changed,
    /// The script is installed and already has these choices.
    Same,
    /// The script is not installed here, so its choices are skipped.
    Missing,
}

/// One script of an import and what happens to it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ScriptChange {
    pub id: ScriptIdentity,
    pub state: ScriptState,
    /// The triggers of the file or the ones here break the trigger limits, so the ones here stay.
    pub triggers_dropped: bool,
    /// How many sessions and protocol profiles get scoped defaults they do not have here.
    pub scopes_added: usize,
    /// The parameters whose vault entry no entry here has the label of (or several do): they
    /// are imported without it and use their next default.
    pub vault_unmatched: Vec<String>,
}

/// The script choices an export carries.
#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PortableScripts {
    pub scripts: Vec<PortableScript>,
}

impl PortableScripts {
    /// The choices worth exporting, in identity order; `None` when there are none. A vault
    /// field is carried by the label `labels` gives its entry, and left out without one.
    pub fn of(
        entries: &BTreeMap<ScriptIdentity, ScriptEntry>,
        labels: &VaultLabels,
    ) -> Option<Self> {
        let scripts: Vec<PortableScript> = entries
            .iter()
            .filter(|(id, _)| !id.is_file())
            .filter_map(|(id, entry)| PortableScript::of(id, entry, labels))
            .collect();
        (!scripts.is_empty()).then_some(Self { scripts })
    }

    /// The names of the scripts, one per script.
    pub fn names(&self) -> impl Iterator<Item = &str> {
        self.scripts.iter().map(|script| script.id.as_str())
    }

    /// Checks what a file can hold wrong: too many scripts, a script twice, a parameter with
    /// both or neither of a default and a vault field, and choices over the limits of the
    /// settings file.
    pub(crate) fn validate(&self) -> Result<()> {
        if self.scripts.len() > ScriptSettings::MAX_SCRIPTS {
            return Err(ImportError::Invalid(format!(
                "the script settings hold more than {} scripts",
                ScriptSettings::MAX_SCRIPTS
            )));
        }
        for (index, script) in self.scripts.iter().enumerate() {
            if self.scripts[..index]
                .iter()
                .any(|seen| seen.id == script.id)
            {
                return Err(ImportError::Invalid(format!(
                    "the script settings list `{}` more than once",
                    script.id
                )));
            }
            let invalid = |problem: String| {
                ImportError::Invalid(format!("script settings for `{}`: {problem}", script.id))
            };
            let params = script
                .parameters
                .iter()
                .chain(script.scopes.iter().flat_map(|scope| &scope.parameters));
            if let Some(problem) = params.filter_map(PortableParameter::problem).next() {
                return Err(invalid(problem));
            }
            script
                .as_entry()
                .check()
                .map_err(|problem| invalid(problem.to_string()))?;
        }
        Ok(())
    }

    /// Each script of the file against the choices stored here, vault fields matched by
    /// `labels`.
    pub(crate) fn changes(
        &self,
        access: &dyn ScriptConfigAccess,
        labels: &VaultLabels,
    ) -> Result<Vec<ScriptChange>> {
        let stored = access.current()?;
        Ok(self
            .scripts
            .iter()
            .map(|script| {
                if !access.exists(&script.id) {
                    return ScriptChange {
                        id: script.id.clone(),
                        state: ScriptState::Missing,
                        triggers_dropped: false,
                        scopes_added: 0,
                        vault_unmatched: Vec::new(),
                    };
                }
                let current = stored.get(&script.id).cloned().unwrap_or_default();
                let (merged, triggers_dropped) = script.over(&current, labels);
                ScriptChange {
                    id: script.id.clone(),
                    state: if merged == current {
                        ScriptState::Same
                    } else {
                        ScriptState::Changed
                    },
                    triggers_dropped,
                    scopes_added: script.scopes_added(&current, labels),
                    vault_unmatched: script.vault_unmatched(labels),
                }
            })
            .collect())
    }

    /// Writes the scripts that are installed and differ, one locked update each, and returns
    /// each written script with its choices from before.
    pub(crate) fn apply(
        &self,
        access: &dyn ScriptConfigAccess,
        labels: &VaultLabels,
        written: &mut Vec<(ScriptIdentity, ScriptEntry)>,
    ) -> Result<Vec<ScriptChange>> {
        let changes = self.changes(access, labels)?;
        for (script, change) in self.scripts.iter().zip(&changes) {
            if change.state != ScriptState::Changed {
                continue;
            }
            let mut previous = None;
            access.update(&script.id, &mut |entry| {
                previous = Some(entry.clone());
                *entry = script.over(entry, labels).0;
            })?;
            if let Some(previous) = previous {
                written.push((script.id.clone(), previous));
            }
        }
        Ok(changes)
    }
}
