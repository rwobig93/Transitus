//! The unsaved choices of a Properties window for one script ([`SettingsDraft`]) and where
//! they are saved ([`SettingsStore`]).
//!
//! A draft starts from the entry the settings file held when the window took its snapshot and
//! is only written when the user saves; closing the window drops it. `None` in a field means
//! "use the script's own setting", which the saved entry leaves out.
//!
//! Each declared parameter gets a [`ParamDraft`]: a Default value control for a parameter that
//! is not a secret, checked with the declaration's own rules ([`FormField::check_answer`]), and
//! the name of the script secret bound to a secret parameter. A draft with a value its
//! declaration refuses has no entry to save. A saved choice the script no longer accepts is
//! kept as it was until the user removes it or replaces it.
//!
//! The triggers are a [`ScheduleDraft`] in the same draft, so a Save writes them with the rest
//! of the entry and neither overwrites the other.

use transitus_core::model::{
    AskSetting, DefaultValue, ParamOverride, ScriptEntry, ScriptIdentity, ScriptResultWindow,
    ScriptSecretName, ScriptSettings, ScriptTriggers,
};
use transitus_script::api::{FormField, FormFieldType, FormValue};
use transitus_script::host::{StaleOverride, StalePart};

use super::schedule::{ScheduleDraft, ScheduleEdit};
use crate::automation::prompt::{Edit, Entry, Standing};

/// The Default value control of a declared parameter that is not a secret.
pub struct DefaultInput {
    field: FormField,
    entry: Entry,
    /// The control holds the user's value; otherwise it shows the declared default and saves
    /// nothing.
    chosen: bool,
}

impl DefaultInput {
    /// The control of `field` showing `saved` when it fits the declaration, else the declared
    /// default; whether `saved` was taken.
    fn new(field: &FormField, saved: Option<&DefaultValue>) -> (Self, bool) {
        let fitting = saved.and_then(|saved| field.check_answer(&FormValue::from(saved)).ok());
        let chosen = fitting.is_some();
        let shown = FormField {
            default: fitting.or_else(|| field.default.clone()),
            ..field.clone()
        };
        let input = Self {
            entry: Entry::of(&shown),
            field: field.clone(),
            chosen,
        };
        (input, chosen)
    }

    pub fn field(&self) -> &FormField {
        &self.field
    }

    pub fn entry(&self) -> &Entry {
        &self.entry
    }

    /// Whether the control holds the user's value rather than the declared default.
    pub fn is_chosen(&self) -> bool {
        self.chosen
    }

    /// How the value stands against the declaration.
    pub fn standing(&self) -> Standing {
        self.entry.standing(&self.field)
    }

    /// The value to save: `Ok(None)` when the control is empty, the error when the declaration
    /// refuses it.
    fn value(&self) -> Result<Option<DefaultValue>, String> {
        match self.standing() {
            Standing::Ready(value) => Ok(value.as_ref().map(DefaultValue::from)),
            Standing::Missing => Ok(None),
            Standing::Invalid(message) => Err(message),
        }
    }

    fn apply(&mut self, edit: Edit) {
        self.entry.apply(edit);
        self.chosen = true;
    }

    /// Back to the declared default.
    fn clear(&mut self) {
        self.entry = Entry::of(&self.field);
        self.chosen = false;
    }
}

/// The choices for one parameter, being edited.
pub struct ParamDraft {
    name: String,
    /// The default and binding as loaded, written back as they are unless the user changes
    /// them: one the declaration no longer accepts stays until it is removed.
    kept: ParamOverride,
    /// The Default value control; `None` for a secret or a parameter the script no longer
    /// declares.
    default: Option<DefaultInput>,
    /// The script secret name as typed or picked, for a declared secret parameter only.
    secret: Option<String>,
}

impl ParamDraft {
    /// The draft of the declared parameter `field` from the choices `saved` for it.
    fn declared(field: &FormField, saved: Option<&ParamOverride>) -> Self {
        let mut kept = saved.cloned().unwrap_or_else(|| ParamOverride {
            name: field.name.clone(),
            ..ParamOverride::default()
        });
        let (default, secret) = if field.field_type == FormFieldType::Secret {
            let typed = kept.secret.take().map(String::from).unwrap_or_default();
            (None, Some(typed))
        } else {
            let (input, taken) = DefaultInput::new(field, kept.default.as_ref());
            if taken {
                kept.default = None;
            }
            (Some(input), None)
        };
        Self {
            name: field.name.clone(),
            kept,
            default,
            secret,
        }
    }

    /// The draft of choices for a parameter the script does not declare: kept as they are.
    fn undeclared(saved: &ParamOverride) -> Self {
        Self {
            name: saved.name.clone(),
            kept: saved.clone(),
            default: None,
            secret: None,
        }
    }

    /// The Default value control of a declared parameter that is not a secret.
    pub fn default_input(&self) -> Option<&DefaultInput> {
        self.default.as_ref()
    }

    /// The script secret name as typed, for a declared secret parameter.
    pub fn secret_text(&self) -> Option<&str> {
        self.secret.as_deref()
    }

    /// The script secret the parameter is bound to, when the typed name is one.
    pub fn binding(&self) -> Option<ScriptSecretName> {
        self.binding_result().ok().flatten()
    }

    /// Whether Clear has a default to drop.
    pub fn has_default(&self) -> bool {
        self.kept.default.is_some() || self.default.as_ref().is_some_and(DefaultInput::is_chosen)
    }

    fn binding_result(&self) -> Result<Option<ScriptSecretName>, String> {
        match self.secret.as_deref().map(str::trim) {
            None => Ok(self.kept.secret.clone()),
            Some("") => Ok(None),
            Some(typed) => ScriptSecretName::parse(typed)
                .map(Some)
                .map_err(|err| err.to_string()),
        }
    }

    /// Why the default or the secret name cannot be saved.
    pub fn error(&self) -> Option<String> {
        let default = self.default.as_ref().and_then(|input| input.value().err());
        default.or_else(|| self.binding_result().err())
    }

    /// The default from the control when the user chose one, else the one kept.
    fn default_value(&self) -> Result<Option<DefaultValue>, String> {
        match &self.default {
            Some(input) if input.is_chosen() => input.value(),
            _ => Ok(self.kept.default.clone()),
        }
    }

    /// The choices to save, or why one of them cannot be.
    pub fn to_override(&self) -> Result<ParamOverride, String> {
        Ok(ParamOverride {
            name: self.name.clone(),
            default: self.default_value()?,
            secret: self.binding_result()?,
        })
    }

    fn edit_default(&mut self, edit: Edit) {
        if let Some(input) = &mut self.default {
            input.apply(edit);
        }
    }

    fn clear_default(&mut self) {
        self.kept.default = None;
        if let Some(input) = &mut self.default {
            input.clear();
        }
    }

    fn set_secret(&mut self, typed: String) {
        if let Some(secret) = &mut self.secret {
            *secret = typed;
        }
    }

    /// Drops the `part` of the choices that no longer fits the script.
    fn drop_stale(&mut self, part: StalePart) {
        match part {
            StalePart::Parameter => {}
            StalePart::Default => self.kept.default = None,
            StalePart::Binding => self.kept.secret = None,
        }
    }
}

/// What the user is choosing for the script `identity`, against the entry it was loaded from.
pub struct SettingsDraft {
    identity: ScriptIdentity,
    /// The declared parameters, in declaration order.
    fields: Vec<FormField>,
    /// The entry as last loaded or saved; what Reset goes back to.
    loaded: ScriptEntry,
    ask: Option<AskSetting>,
    result_window: Option<ScriptResultWindow>,
    /// The saved choices in their saved order, then the other declared parameters.
    params: Vec<ParamDraft>,
    /// The triggers.
    schedule: ScheduleDraft,
}

impl SettingsDraft {
    /// A draft of `loaded`, the entry of `identity`, which declares `fields`, with nothing
    /// changed yet.
    pub fn new(identity: ScriptIdentity, loaded: ScriptEntry, fields: Vec<FormField>) -> Self {
        let mut draft = Self {
            identity,
            fields,
            loaded: ScriptEntry::default(),
            ask: None,
            result_window: None,
            params: Vec::new(),
            schedule: ScheduleDraft::of(&ScriptTriggers::default()),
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

    /// The triggers being edited.
    pub fn schedule(&self) -> &ScheduleDraft {
        &self.schedule
    }

    /// Applies `edit` to the triggers.
    pub fn edit_schedule(&mut self, edit: ScheduleEdit) {
        self.schedule.apply(edit);
    }

    /// The draft of parameter `name`.
    pub fn param(&self, name: &str) -> Option<&ParamDraft> {
        self.params.iter().find(|param| param.name == name)
    }

    fn param_mut(&mut self, name: &str) -> Option<&mut ParamDraft> {
        self.params.iter_mut().find(|param| param.name == name)
    }

    /// Applies `edit` to the Default value control of `name`.
    pub fn edit_default(&mut self, name: &str, edit: Edit) {
        if let Some(param) = self.param_mut(name) {
            param.edit_default(edit);
        }
    }

    /// Drops the user's default for `name`: runs use the declared one.
    pub fn clear_default(&mut self, name: &str) {
        if let Some(param) = self.param_mut(name) {
            param.clear_default();
        }
    }

    /// Sets the script secret name typed or picked for the secret parameter `name`; empty
    /// unbinds it.
    pub fn set_secret(&mut self, name: &str, typed: String) {
        if let Some(param) = self.param_mut(name) {
            param.set_secret(typed);
        }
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
            if stale.part == StalePart::Parameter {
                if !self.fields.iter().any(|field| field.name == stale.name) {
                    self.params.remove(index);
                }
            } else {
                self.params[index].drop_stale(stale.part);
            }
        }
    }

    /// Back to the entry as loaded or last saved.
    pub fn reset(&mut self) {
        let loaded = self.loaded.clone();
        self.saved(loaded);
    }

    /// Whether saving would change the entry; a draft with a refused value counts as changed.
    pub fn is_dirty(&self) -> bool {
        self.to_entry()
            .is_none_or(|entry| entry != Self::compacted(self.loaded.clone()))
    }

    /// Whether every value fits its declaration and the triggers can be saved.
    pub fn is_valid(&self) -> bool {
        self.params.iter().all(|param| param.to_override().is_ok())
            && self.schedule.error().is_none()
    }

    /// The entry to save: the loaded one with the draft's choices in place, so a choice this
    /// draft does not edit stays as loaded. A field left on the script's own setting and a
    /// parameter that chooses nothing are left out. `None` while a value does not fit its
    /// declaration: nothing invalid is ever saved.
    pub fn to_entry(&self) -> Option<ScriptEntry> {
        let mut entry = self.loaded.clone();
        entry.ask = self.ask;
        entry.result_window = self.result_window;
        entry.parameters = self
            .params
            .iter()
            .map(ParamDraft::to_override)
            .collect::<Result<_, _>>()
            .ok()?;
        if self.schedule.is_dirty() {
            entry.triggers = self.schedule.triggers().ok()?;
        }
        Some(Self::compacted(entry))
    }

    /// `entry` was saved (or loaded): the draft starts from it again.
    pub fn saved(&mut self, entry: ScriptEntry) {
        self.ask = entry.ask;
        self.result_window = entry.result_window;
        let mut params: Vec<ParamDraft> = entry
            .parameters
            .iter()
            .filter(|saved| !saved.is_empty())
            .map(
                |saved| match self.fields.iter().find(|f| f.name == saved.name) {
                    Some(field) => ParamDraft::declared(field, Some(saved)),
                    None => ParamDraft::undeclared(saved),
                },
            )
            .collect();
        for field in &self.fields {
            if !params.iter().any(|param| param.name == field.name) {
                params.push(ParamDraft::declared(field, None));
            }
        }
        self.params = params;
        self.schedule = ScheduleDraft::of(&entry.triggers);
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
    use transitus_script::api::FormChoice;

    use super::*;

    fn identity() -> ScriptIdentity {
        ScriptIdentity::parse("network/backup.lua").expect("identity")
    }

    fn field(name: &str, field_type: FormFieldType) -> FormField {
        FormField {
            name: name.to_owned(),
            field_type,
            label: None,
            description: None,
            default: None,
            required: None,
            choices: None,
            min: None,
            max: None,
            pattern: None,
            max_length: None,
            multiline: None,
        }
    }

    fn choices(values: &[&str]) -> Option<Vec<FormChoice>> {
        Some(
            values
                .iter()
                .map(|value| FormChoice {
                    value: (*value).to_owned(),
                    label: None,
                })
                .collect(),
        )
    }

    /// `folder` (text), `count` (1 to 9, default 3), `modes` (several of a, b, c) and `token`
    /// (a secret).
    fn fields() -> Vec<FormField> {
        vec![
            field("folder", FormFieldType::String),
            FormField {
                min: Some(1.0),
                max: Some(9.0),
                default: Some(FormValue::Integer(3)),
                ..field("count", FormFieldType::Integer)
            },
            FormField {
                choices: choices(&["a", "b", "c"]),
                ..field("modes", FormFieldType::Multichoice)
            },
            field("token", FormFieldType::Secret),
        ]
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

    fn draft(loaded: ScriptEntry) -> SettingsDraft {
        SettingsDraft::new(identity(), loaded, fields())
    }

    fn saved_default(draft: &SettingsDraft, name: &str) -> Option<DefaultValue> {
        draft
            .to_entry()
            .expect("valid")
            .parameter(name)
            .and_then(|param| param.default.clone())
    }

    #[test]
    fn a_fresh_draft_is_clean_and_saves_the_loaded_entry() {
        let draft = draft(loaded());

        assert!(!draft.is_dirty());
        assert_eq!(draft.to_entry(), Some(loaded()));
        assert_eq!(draft.ask(), Some(AskSetting::Never));
    }

    #[test]
    fn a_choice_marks_the_draft_dirty_and_choosing_the_loaded_value_again_cleans_it() {
        let mut draft = draft(ScriptEntry::default());

        draft.set_ask(Some(AskSetting::Always));
        assert!(draft.is_dirty());
        assert_eq!(
            draft.to_entry().expect("valid").ask,
            Some(AskSetting::Always)
        );

        draft.set_ask(None);
        assert!(
            !draft.is_dirty(),
            "using the script setting is the loaded state"
        );
        assert_eq!(draft.to_entry(), Some(ScriptEntry::default()));

        draft.set_result_window(Some(ScriptResultWindow::Auto));
        assert_eq!(
            draft.to_entry().expect("valid").result_window,
            Some(ScriptResultWindow::Auto)
        );
    }

    #[test]
    fn reset_goes_back_to_the_loaded_entry_and_saved_moves_it() {
        let mut draft = draft(loaded());
        draft.set_ask(None);
        draft.set_result_window(Some(ScriptResultWindow::Auto));
        draft.edit_default("folder", Edit::Text("/tmp".into()));

        draft.reset();
        assert_eq!(draft.to_entry(), Some(loaded()));

        draft.set_ask(Some(AskSetting::Always));
        let saved = draft.to_entry().expect("valid");
        draft.saved(saved.clone());
        assert!(!draft.is_dirty());
        draft.reset();
        assert_eq!(draft.to_entry(), Some(saved));
    }

    #[test]
    fn removing_stale_choices_drops_only_the_part_that_no_longer_fits() {
        let mut entry = loaded();
        entry.parameter_mut("folder").secret =
            Some(ScriptSecretName::parse("netbox").expect("name"));
        let mut draft = draft(entry.clone());
        assert_eq!(draft.to_entry(), Some(entry), "kept until removed");
        let stale = |name: &str, part| StaleOverride {
            name: name.to_owned(),
            reason: "no longer fits".to_owned(),
            part,
            target: None,
        };

        draft.remove_stale(&[
            stale("ghost", StalePart::Parameter),
            stale("folder", StalePart::Binding),
        ]);

        assert!(draft.is_dirty());
        let entry = draft.to_entry().expect("valid");
        let names: Vec<_> = entry
            .parameters
            .iter()
            .map(|param| param.name.as_str())
            .collect();
        assert_eq!(names, ["folder", "token"], "the ghost goes");
        let folder = entry.parameter("folder").expect("folder");
        assert_eq!(folder.default, Some(DefaultValue::Text("/srv".into())));
        assert_eq!(folder.secret, None, "only the binding of the text goes");
    }

    #[test]
    fn a_whole_number_outside_its_range_is_refused_and_never_saved() {
        let mut draft = draft(ScriptEntry::default());

        draft.edit_default("count", Edit::Text("12".into()));

        let param = draft.param("count").expect("count");
        assert!(
            param
                .error()
                .is_some_and(|error| error.contains("out of range")),
            "{:?}",
            param.error()
        );
        assert!(!draft.is_valid());
        assert_eq!(draft.to_entry(), None, "nothing to save");
        assert!(draft.is_dirty(), "Reset can go back");

        draft.edit_default("count", Edit::Text("7".into()));
        assert_eq!(
            saved_default(&draft, "count"),
            Some(DefaultValue::Integer(7))
        );
    }

    #[test]
    fn a_text_that_is_not_a_number_is_refused() {
        let mut draft = draft(ScriptEntry::default());
        draft.edit_default("count", Edit::Text("seven".into()));
        assert!(draft.param("count").expect("count").error().is_some());
        assert_eq!(draft.to_entry(), None);
    }

    #[test]
    fn a_choice_default_must_be_a_declared_choice() {
        let fields = vec![FormField {
            choices: choices(&["fast", "safe"]),
            ..field("mode", FormFieldType::Choice)
        }];
        let mut draft = SettingsDraft::new(identity(), ScriptEntry::default(), fields);

        draft.edit_default("mode", Edit::Pick("reckless".into()));
        assert_eq!(draft.to_entry(), None, "an undeclared choice is refused");

        draft.edit_default("mode", Edit::Pick("safe".into()));
        assert_eq!(
            saved_default(&draft, "mode"),
            Some(DefaultValue::Text("safe".into()))
        );
    }

    #[test]
    fn a_multichoice_default_round_trips_as_a_list() {
        let mut draft = draft(ScriptEntry::default());
        draft.edit_default("modes", Edit::Toggle(0, true));
        draft.edit_default("modes", Edit::Toggle(2, true));

        let saved = draft.to_entry().expect("valid");
        assert_eq!(
            saved
                .parameter("modes")
                .and_then(|param| param.default.clone()),
            Some(DefaultValue::List(vec!["a".into(), "c".into()]))
        );
        let reopened = SettingsDraft::new(identity(), saved.clone(), fields());
        let input = reopened
            .param("modes")
            .and_then(ParamDraft::default_input)
            .expect("a control");
        assert!(input.is_chosen());
        assert_eq!(
            input.standing(),
            Standing::Ready(Some(FormValue::List(vec!["a".into(), "c".into()])))
        );
        assert!(!reopened.is_dirty());
        assert_eq!(reopened.to_entry(), Some(saved));
    }

    #[test]
    fn clear_drops_the_users_default_and_shows_the_declared_one() {
        let mut entry = ScriptEntry::default();
        entry.parameter_mut("count").default = Some(DefaultValue::Integer(5));
        let mut draft = draft(entry);
        assert_eq!(
            saved_default(&draft, "count"),
            Some(DefaultValue::Integer(5))
        );

        draft.clear_default("count");

        assert_eq!(saved_default(&draft, "count"), None);
        assert!(draft.to_entry().expect("valid").parameters.is_empty());
        let input = draft
            .param("count")
            .and_then(ParamDraft::default_input)
            .expect("a control");
        assert!(!input.is_chosen());
        assert_eq!(
            input.standing(),
            Standing::Ready(Some(FormValue::Integer(3))),
            "the declared default is shown"
        );
    }

    #[test]
    fn a_saved_default_that_no_longer_fits_is_kept_until_removed() {
        let mut entry = ScriptEntry::default();
        entry.parameter_mut("count").default = Some(DefaultValue::Integer(40));
        let mut draft = draft(entry.clone());

        assert!(!draft.is_dirty());
        assert_eq!(draft.to_entry(), Some(entry));
        let input = draft
            .param("count")
            .and_then(ParamDraft::default_input)
            .expect("a control");
        assert!(!input.is_chosen(), "the control shows the declared default");

        draft.remove_stale(&[StaleOverride {
            name: "count".into(),
            reason: "too big".into(),
            part: StalePart::Default,
            target: None,
        }]);
        assert_eq!(saved_default(&draft, "count"), None);
    }

    #[test]
    fn a_secret_parameter_takes_a_secret_name_and_no_default() {
        let mut draft = draft(ScriptEntry::default());
        let token = draft.param("token").expect("token");
        assert!(token.default_input().is_none());
        assert_eq!(token.secret_text(), Some(""));

        draft.set_secret("token", "Not A Name".into());
        assert!(draft.param("token").expect("token").error().is_some());
        assert_eq!(draft.to_entry(), None);

        draft.set_secret("token", "netbox".into());
        let entry = draft.to_entry().expect("valid");
        assert_eq!(
            entry
                .parameter("token")
                .and_then(|param| param.secret.as_ref())
                .map(ScriptSecretName::as_str),
            Some("netbox")
        );

        draft.set_secret("token", String::new());
        assert!(draft.to_entry().expect("valid").parameters.is_empty());

        draft.set_secret("folder", "netbox".into());
        assert!(
            draft.to_entry().expect("valid").parameters.is_empty(),
            "only a secret parameter takes a binding"
        );
    }
}
