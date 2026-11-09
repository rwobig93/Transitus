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

use std::collections::BTreeMap;

use serde::{Deserialize, Serialize};
use transitus_core::model::{
    AskSetting, DefaultValue, ScriptEntry, ScriptIdentity, ScriptResultWindow, ScriptSettings,
    ScriptSettingsError, ScriptTriggers,
};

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

/// One parameter default. A parameter that only has a secret binding is not carried.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PortableParameter {
    pub name: String,
    pub default: DefaultValue,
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
    /// Triggers that do not read are dropped while the file is parsed, as when the settings
    /// file is loaded.
    #[serde(default, skip_serializing_if = "ScriptTriggers::is_empty")]
    pub triggers: ScriptTriggers,
}

impl PortableScript {
    fn of(id: &ScriptIdentity, entry: &ScriptEntry) -> Option<Self> {
        let script = Self {
            id: id.clone(),
            ask: entry.ask,
            result_window: entry.result_window,
            parameters: entry
                .parameters
                .iter()
                .filter_map(|param| {
                    Some(PortableParameter {
                        name: param.name.clone(),
                        default: param.default.clone()?,
                    })
                })
                .collect(),
            triggers: entry.triggers.clone(),
        };
        (!script.is_empty()).then_some(script)
    }

    fn is_empty(&self) -> bool {
        self.ask.is_none()
            && self.result_window.is_none()
            && self.parameters.is_empty()
            && self.triggers.is_empty()
    }

    /// The choices as the settings file would hold them with no secret binding.
    fn as_entry(&self) -> ScriptEntry {
        let mut entry = ScriptEntry {
            ask: self.ask,
            result_window: self.result_window,
            triggers: self.triggers.clone(),
            ..ScriptEntry::default()
        };
        for param in &self.parameters {
            entry.parameter_mut(&param.name).default = Some(param.default.clone());
        }
        entry
    }

    /// `current` with this script's choices in place of its own: the ask, result window,
    /// defaults and triggers. Secret bindings stay. Triggers that break the limits are not
    /// taken (the second value is then `true`) and the current ones stay.
    fn over(&self, current: &ScriptEntry) -> (ScriptEntry, bool) {
        let mut entry = current.clone();
        entry.ask = self.ask;
        entry.result_window = self.result_window;
        for param in &mut entry.parameters {
            param.default = None;
        }
        for param in &self.parameters {
            entry.parameter_mut(&param.name).default = Some(param.default.clone());
        }
        entry.parameters.retain(|param| !param.is_empty());
        let dropped = self.triggers.validate().is_err();
        if !dropped {
            entry.triggers = self.triggers.clone();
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
    /// The triggers of the file break the trigger limits, so the ones here stay.
    pub triggers_dropped: bool,
}

/// The script choices an export carries.
#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PortableScripts {
    pub scripts: Vec<PortableScript>,
}

impl PortableScripts {
    /// The choices worth exporting, in identity order; `None` when there are none.
    pub fn of(entries: &BTreeMap<ScriptIdentity, ScriptEntry>) -> Option<Self> {
        let scripts: Vec<PortableScript> = entries
            .iter()
            .filter(|(id, _)| !id.is_file())
            .filter_map(|(id, entry)| PortableScript::of(id, entry))
            .collect();
        (!scripts.is_empty()).then_some(Self { scripts })
    }

    /// The names of the scripts, one per script.
    pub fn names(&self) -> impl Iterator<Item = &str> {
        self.scripts.iter().map(|script| script.id.as_str())
    }

    /// Checks what a file can hold wrong: too many scripts, a script twice and choices over
    /// the limits of the settings file.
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
            script.as_entry().check().map_err(|problem| {
                ImportError::Invalid(format!("script settings for `{}`: {problem}", script.id))
            })?;
        }
        Ok(())
    }

    /// Each script of the file against the choices stored here.
    pub(crate) fn changes(&self, access: &dyn ScriptConfigAccess) -> Result<Vec<ScriptChange>> {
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
                    };
                }
                let current = stored.get(&script.id).cloned().unwrap_or_default();
                let (merged, triggers_dropped) = script.over(&current);
                ScriptChange {
                    id: script.id.clone(),
                    state: if merged == current {
                        ScriptState::Same
                    } else {
                        ScriptState::Changed
                    },
                    triggers_dropped,
                }
            })
            .collect())
    }

    /// Writes the scripts that are installed and differ, one locked update each, and returns
    /// each written script with its choices from before.
    pub(crate) fn apply(
        &self,
        access: &dyn ScriptConfigAccess,
        written: &mut Vec<(ScriptIdentity, ScriptEntry)>,
    ) -> Result<Vec<ScriptChange>> {
        let changes = self.changes(access)?;
        for (script, change) in self.scripts.iter().zip(&changes) {
            if change.state != ScriptState::Changed {
                continue;
            }
            let mut previous = None;
            access.update(&script.id, &mut |entry| {
                previous = Some(entry.clone());
                *entry = script.over(entry).0;
            })?;
            if let Some(previous) = previous {
                written.push((script.id.clone(), previous));
            }
        }
        Ok(changes)
    }
}
