//! The unsaved choices of a Properties window for one script ([`SettingsDraft`]) and where
//! they are saved ([`SettingsStore`]).
//!
//! A draft starts from the entry the settings file held when the window took its snapshot and
//! is only written when the user saves; closing the window drops it. `None` in a field means
//! "use the script's own setting", which the saved entry leaves out.

use transitus_core::model::{
    AskSetting, DefaultValue, ParamOverride, ScriptEntry, ScriptIdentity, ScriptResultWindow,
    ScriptSecretName, ScriptSettings,
};
use transitus_script::host::{StaleOverride, StalePart};

/// The choices for one parameter, being edited.
#[derive(Clone, Debug, Default, PartialEq)]
pub struct ParamDraft {
    pub name: String,
    pub default: Option<DefaultValue>,
    pub secret: Option<ScriptSecretName>,
}

impl From<&ParamOverride> for ParamDraft {
    fn from(chosen: &ParamOverride) -> Self {
        Self {
            name: chosen.name.clone(),
            default: chosen.default.clone(),
            secret: chosen.secret.clone(),
        }
    }
}

impl ParamDraft {
    fn is_empty(&self) -> bool {
        self.default.is_none() && self.secret.is_none()
    }

    fn to_override(&self) -> ParamOverride {
        ParamOverride {
            name: self.name.clone(),
            default: self.default.clone(),
            secret: self.secret.clone(),
        }
    }
}

/// What the user is choosing for the script `identity`, against the entry it was loaded from.
#[derive(Clone, Debug, PartialEq)]
pub struct SettingsDraft {
    identity: ScriptIdentity,
    /// The entry as last loaded or saved; what Reset goes back to.
    loaded: ScriptEntry,
    ask: Option<AskSetting>,
    result_window: Option<ScriptResultWindow>,
    params: Vec<ParamDraft>,
}

impl SettingsDraft {
    /// A draft of `loaded`, the entry of `identity`, with nothing changed yet.
    pub fn new(identity: ScriptIdentity, loaded: ScriptEntry) -> Self {
        let mut draft = Self {
            identity,
            loaded: ScriptEntry::default(),
            ask: None,
            result_window: None,
            params: Vec::new(),
        };
        draft.saved(loaded);
        draft
    }

    pub fn identity(&self) -> &ScriptIdentity {
        &self.identity
    }

    /// The ask mode chosen; `None` uses the script's own.
    pub fn ask(&self) -> Option<AskSetting> {
        self.ask
    }

    /// The result window choice; `None` uses the script's own.
    pub fn result_window(&self) -> Option<ScriptResultWindow> {
        self.result_window
    }

    pub fn set_ask(&mut self, ask: Option<AskSetting>) {
        self.ask = ask;
    }

    pub fn set_result_window(&mut self, result_window: Option<ScriptResultWindow>) {
        self.result_window = result_window;
    }

    /// Drops the parts of the parameter choices that `stale` lists as no longer fitting the
    /// script.
    pub fn remove_stale(&mut self, stale: &[StaleOverride]) {
        for stale in stale {
            let Some(index) = self
                .params
                .iter()
                .position(|param| param.name == stale.name)
            else {
                continue;
            };
            match stale.part {
                StalePart::Parameter => {
                    self.params.remove(index);
                }
                StalePart::Default => self.params[index].default = None,
                StalePart::Binding => self.params[index].secret = None,
            }
        }
    }

    /// Back to the entry as loaded or last saved.
    pub fn reset(&mut self) {
        let loaded = self.loaded.clone();
        self.saved(loaded);
    }

    /// Whether saving would change the entry.
    pub fn is_dirty(&self) -> bool {
        self.to_entry() != Self::compacted(self.loaded.clone())
    }

    /// The entry to save: the loaded one with the draft's choices in place, so a choice this
    /// draft does not edit stays as loaded. A field left on the script's own setting and a
    /// parameter that chooses nothing are left out.
    pub fn to_entry(&self) -> ScriptEntry {
        let mut entry = self.loaded.clone();
        entry.ask = self.ask;
        entry.result_window = self.result_window;
        entry.parameters = self.params.iter().map(ParamDraft::to_override).collect();
        Self::compacted(entry)
    }

    /// `entry` was saved (or loaded): the draft starts from it again.
    pub fn saved(&mut self, entry: ScriptEntry) {
        self.ask = entry.ask;
        self.result_window = entry.result_window;
        self.params = entry
            .parameters
            .iter()
            .map(ParamDraft::from)
            .filter(|param| !param.is_empty())
            .collect();
        self.loaded = entry;
    }

    fn compacted(mut entry: ScriptEntry) -> ScriptEntry {
        entry.parameters.retain(|param| !param.is_empty());
        entry
    }
}

/// Where a Properties window saves the entry of a script.
pub trait SettingsStore: Send + Sync {
    /// Replaces the entry of `identity` with `entry` (blocking: call it off the UI thread).
    /// The text of an error says why nothing was written.
    fn save(&self, identity: &ScriptIdentity, entry: &ScriptEntry) -> Result<(), String>;
}

impl SettingsStore for ScriptSettings {
    fn save(&self, identity: &ScriptIdentity, entry: &ScriptEntry) -> Result<(), String> {
        self.update(identity, |current| *current = entry.clone())
            .map_err(|err| err.to_string())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn identity() -> ScriptIdentity {
        ScriptIdentity::parse("network/backup.lua").expect("identity")
    }

    fn loaded() -> ScriptEntry {
        let mut entry = ScriptEntry {
            ask: Some(AskSetting::Never),
            ..ScriptEntry::default()
        };
        entry.parameter_mut("folder").default = Some(DefaultValue::Text("/srv".into()));
        entry.parameter_mut("ghost").default = Some(DefaultValue::Integer(3));
        entry.parameter_mut("token").secret =
            Some(ScriptSecretName::parse("netbox").expect("name"));
        entry
    }

    #[test]
    fn a_fresh_draft_is_clean_and_saves_the_loaded_entry() {
        let draft = SettingsDraft::new(identity(), loaded());

        assert!(!draft.is_dirty());
        assert_eq!(draft.to_entry(), loaded());
        assert_eq!(draft.ask(), Some(AskSetting::Never));
    }

    #[test]
    fn a_choice_marks_the_draft_dirty_and_choosing_the_loaded_value_again_cleans_it() {
        let mut draft = SettingsDraft::new(identity(), ScriptEntry::default());

        draft.set_ask(Some(AskSetting::Always));
        assert!(draft.is_dirty());
        assert_eq!(draft.to_entry().ask, Some(AskSetting::Always));

        draft.set_ask(None);
        assert!(
            !draft.is_dirty(),
            "using the script setting is the loaded state"
        );
        assert_eq!(draft.to_entry(), ScriptEntry::default());

        draft.set_result_window(Some(ScriptResultWindow::Auto));
        assert_eq!(
            draft.to_entry().result_window,
            Some(ScriptResultWindow::Auto)
        );
    }

    #[test]
    fn reset_goes_back_to_the_loaded_entry_and_saved_moves_it() {
        let mut draft = SettingsDraft::new(identity(), loaded());
        draft.set_ask(None);
        draft.set_result_window(Some(ScriptResultWindow::Auto));

        draft.reset();
        assert_eq!(draft.to_entry(), loaded());

        draft.set_ask(Some(AskSetting::Always));
        let saved = draft.to_entry();
        draft.saved(saved.clone());
        assert!(!draft.is_dirty());
        draft.reset();
        assert_eq!(draft.to_entry(), saved);
    }

    #[test]
    fn removing_stale_choices_drops_only_the_part_that_no_longer_fits() {
        let mut draft = SettingsDraft::new(identity(), loaded());
        let stale = |name: &str, part| StaleOverride {
            name: name.to_owned(),
            reason: "no longer fits".to_owned(),
            part,
        };

        draft.remove_stale(&[
            stale("ghost", StalePart::Parameter),
            stale("token", StalePart::Binding),
        ]);

        assert!(draft.is_dirty());
        let entry = draft.to_entry();
        let names: Vec<_> = entry
            .parameters
            .iter()
            .map(|param| param.name.as_str())
            .collect();
        assert_eq!(names, ["folder"], "the token chooses nothing any more");
        assert_eq!(
            entry
                .parameter("folder")
                .and_then(|param| param.default.clone()),
            Some(DefaultValue::Text("/srv".into()))
        );
    }
}
