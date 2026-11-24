//! The user's per-script choices as the run paths and the Properties window read them: the
//! settings file together with the means to tell which script a file is.

use std::path::Path;

use transitus_core::model::{LoadedSettings, ScriptEntry, ScriptIdentity, ScriptSettings};
use transitus_script::host::ScriptIdentities;

/// Where the settings are and how a script file is named in them.
#[derive(Clone, Debug)]
pub struct UserChoices {
    settings: ScriptSettings,
    identities: ScriptIdentities,
}

impl UserChoices {
    pub fn new(settings: ScriptSettings, identities: ScriptIdentities) -> Self {
        Self {
            settings,
            identities,
        }
    }

    /// Reads the settings file now (blocking), so an edit applies to the next run.
    pub fn load(&self) -> LoadedChoices {
        LoadedChoices {
            loaded: self.settings.load(),
            identities: Some(self.identities.clone()),
        }
    }
}

/// The settings file as read once, to look up any number of script files.
#[derive(Clone, Debug, Default)]
pub struct LoadedChoices {
    loaded: LoadedSettings,
    identities: Option<ScriptIdentities>,
}

impl LoadedChoices {
    /// Why the file is ignored, when it is invalid.
    pub fn problem(&self) -> Option<&str> {
        self.loaded.problem()
    }

    /// How script files are named, when known.
    pub fn identities(&self) -> Option<&ScriptIdentities> {
        self.identities.as_ref()
    }

    /// The identity of the script file at `path`, as the host derives it.
    pub fn identify(&self, path: &Path) -> Option<ScriptIdentity> {
        self.identities.as_ref()?.identify(path)
    }

    /// The choices for the script file at `path`; empty when there are none, the file cannot be
    /// identified or the settings file is invalid.
    pub fn entry(&self, path: &Path) -> ScriptEntry {
        self.identify(path)
            .map(|identity| self.entry_for(&identity))
            .unwrap_or_default()
    }

    /// The choices for the script `identity`; empty when there are none or the settings file
    /// is invalid.
    pub fn entry_for(&self, identity: &ScriptIdentity) -> ScriptEntry {
        self.loaded.for_script(identity)
    }
}
