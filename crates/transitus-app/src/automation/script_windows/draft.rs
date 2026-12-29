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
    AskSetting, CredentialRef, DefaultValue, LoadedSettings, ParamOverride, ScopeTarget,
    ScriptEntry, ScriptIdentity, ScriptResultWindow, ScriptScope, ScriptSecretName, ScriptSettings,
    ScriptTriggers, VaultField, VaultRef,
};
use transitus_script::api::{FormField, FormFieldType, FormValue};
use transitus_script::host::{StaleOverride, StalePart};

use super::schedule::{ScheduleDraft, ScheduleEdit};
use crate::automation::prompt::{Edit, Entry, Standing};
use crate::strings;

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

    /// The default the control shows while it holds no value of the user's: the declared one,
    /// or the one a scope inherits.
    pub fn inherited_text(&self) -> Option<String> {
        self.field.default.as_ref().map(FormValue::to_arg)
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

/// Where a parameter that is not a secret takes its default from.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ParamSource {
    /// The value typed in the Default value control.
    Literal,
    /// A field of a vault entry, read when a run starts.
    Vault,
}

/// The vault entry and field picked for a parameter, as far as picked.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct VaultPick {
    pub entry: Option<CredentialRef>,
    pub field: Option<VaultField>,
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
    /// Where the default comes from; only a declared parameter that is not a secret reads a
    /// vault field.
    source: ParamSource,
    /// The vault field picked, kept while the source is switched back and forth.
    vault: VaultPick,
    /// The user overrides the default: Use default is off. Set by loading an override or by
    /// turning Use default off, so a control the user has not typed in yet still counts.
    overriding: bool,
}

impl ParamDraft {
    /// The draft of the declared parameter `field` from the choices `saved` for it.
    fn declared(field: &FormField, saved: Option<&ParamOverride>) -> Self {
        let mut kept = saved.cloned().unwrap_or_else(|| ParamOverride {
            name: field.name.clone(),
            ..ParamOverride::default()
        });
        let mut source = ParamSource::Literal;
        let mut vault = VaultPick::default();
        let (default, secret) = if field.field_type == FormFieldType::Secret {
            let typed = kept.secret.take().map(String::from).unwrap_or_default();
            (None, Some(typed))
        } else {
            let (input, taken) = DefaultInput::new(field, kept.default.as_ref());
            if taken {
                kept.default = None;
            }
            if let Some(saved) = kept.vault.take() {
                source = ParamSource::Vault;
                vault = VaultPick {
                    entry: Some(saved.entry),
                    field: Some(saved.field),
                };
            }
            (Some(input), None)
        };
        let mut param = Self {
            name: field.name.clone(),
            kept,
            default,
            secret,
            source,
            vault,
            overriding: false,
        };
        param.overriding = param.has_default();
        param
    }

    /// The draft of choices for a parameter the script does not declare: kept as they are.
    fn undeclared(saved: &ParamOverride) -> Self {
        Self {
            name: saved.name.clone(),
            kept: saved.clone(),
            default: None,
            secret: None,
            source: ParamSource::Literal,
            vault: VaultPick::default(),
            overriding: false,
        }
    }

    /// The Default value control of a declared parameter that is not a secret.
    pub fn default_input(&self) -> Option<&DefaultInput> {
        self.default.as_ref()
    }

    /// Where the default comes from.
    pub fn source(&self) -> ParamSource {
        self.source
    }

    /// The vault entry and field picked, used while the source is [`ParamSource::Vault`].
    pub fn vault(&self) -> &VaultPick {
        &self.vault
    }

    /// The script secret name as typed, for a declared secret parameter.
    pub fn secret_text(&self) -> Option<&str> {
        self.secret.as_deref()
    }

    /// The script secret the parameter is bound to, when the typed name is one.
    pub fn binding(&self) -> Option<ScriptSecretName> {
        self.binding_result().ok().flatten()
    }

    /// Whether the user overrides the default, so Use default is off.
    pub fn is_overriding(&self) -> bool {
        self.overriding
    }

    /// Whether the draft holds a default of the user's.
    fn has_default(&self) -> bool {
        self.kept.default.is_some()
            || self.source == ParamSource::Vault
            || self.default.as_ref().is_some_and(DefaultInput::is_chosen)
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
        if self.source == ParamSource::Vault {
            return self.vault_ref().err();
        }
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

    /// The vault field picked, or why it is not complete.
    fn vault_ref(&self) -> Result<VaultRef, String> {
        match (self.vault.entry, &self.vault.field) {
            (Some(entry), Some(field)) => Ok(VaultRef {
                entry,
                field: field.clone(),
            }),
            _ => Err(strings::SCRIPT_PROPS_VAULT_INCOMPLETE.to_owned()),
        }
    }

    /// The choices to save, or why one of them cannot be. A vault field replaces the default.
    pub fn to_override(&self) -> Result<ParamOverride, String> {
        if self.source == ParamSource::Vault {
            return Ok(ParamOverride {
                name: self.name.clone(),
                default: None,
                secret: None,
                vault: Some(self.vault_ref()?),
            });
        }
        Ok(ParamOverride {
            name: self.name.clone(),
            default: self.default_value()?,
            secret: self.binding_result()?,
            vault: self.kept.vault.clone(),
        })
    }

    /// A typed value is the default from now on, in place of a vault field.
    fn edit_default(&mut self, edit: Edit) {
        if let Some(input) = &mut self.default {
            input.apply(edit);
            self.source = ParamSource::Literal;
            self.overriding = true;
        }
    }

    /// Use default: drops a typed value and a vault field.
    fn clear_default(&mut self) {
        self.overriding = false;
        self.kept.default = None;
        self.source = ParamSource::Literal;
        self.vault = VaultPick::default();
        if let Some(input) = &mut self.default {
            input.clear();
        }
    }

    /// Takes the default from `source`; only a parameter with a Default value control can.
    fn set_source(&mut self, source: ParamSource) {
        if self.default.is_some() {
            self.source = source;
            self.overriding = true;
        }
    }

    /// Turns Use default off; the control keeps showing the value a run would start with.
    fn start_override(&mut self) {
        if self.default.is_some() {
            self.overriding = true;
        }
    }

    /// Reads the default from `entry`; the field stays picked.
    fn set_vault_entry(&mut self, entry: Option<CredentialRef>) {
        self.vault.entry = entry;
    }

    fn set_vault_field(&mut self, field: VaultField) {
        self.vault.field = Some(field);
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
            StalePart::Vault => self.kept.vault = None,
        }
    }
}

/// The parameter defaults of one script for one session or protocol profile, being edited.
///
/// Only parameters that are not secrets take a scoped default. A control that holds no value of
/// the scope shows what a run would start with without it: the script's own default where the
/// declaration accepts it, else the declared one.
pub struct ScopeDraft {
    target: ScopeTarget,
    /// The declared parameters that are not secrets, each with the default the scope inherits.
    shown: Vec<FormField>,
    /// The scope as loaded or last saved, without the parameters that choose nothing.
    loaded: Option<ScriptScope>,
    params: Vec<ParamDraft>,
}

impl ScopeDraft {
    /// A draft of `saved`, the scope of `target` in the entry `base` of a script that declares
    /// `fields`.
    pub fn new(
        target: ScopeTarget,
        fields: &[FormField],
        saved: Option<&ScriptScope>,
        base: &ScriptEntry,
    ) -> Self {
        let shown = fields
            .iter()
            .filter(|field| field.field_type != FormFieldType::Secret)
            .map(|field| FormField {
                default: base
                    .parameter(&field.name)
                    .and_then(|chosen| chosen.default.as_ref())
                    .and_then(|chosen| field.check_answer(&FormValue::from(chosen)).ok())
                    .or_else(|| field.default.clone()),
                ..field.clone()
            })
            .collect();
        let mut draft = Self {
            target,
            shown,
            loaded: None,
            params: Vec::new(),
        };
        draft.saved(saved.cloned());
        draft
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
        if let Some(param) = self.params.iter_mut().find(|param| param.name == name) {
            param.edit_default(edit);
        }
    }

    /// Drops the scope's default for `name`.
    pub fn clear_default(&mut self, name: &str) {
        if let Some(param) = self.params.iter_mut().find(|param| param.name == name) {
            param.clear_default();
        }
    }

    /// Turns Use default off for `name`.
    pub fn start_override(&mut self, name: &str) {
        if let Some(param) = self.params.iter_mut().find(|param| param.name == name) {
            param.start_override();
        }
    }

    /// The names of the kept choices for parameters the script does not declare any more.
    pub fn undeclared(&self) -> Vec<&str> {
        self.params
            .iter()
            .filter(|param| !self.is_declared(&param.name))
            .map(|param| param.name.as_str())
            .collect()
    }

    fn is_declared(&self, name: &str) -> bool {
        self.shown.iter().any(|field| field.name == name)
    }

    /// Drops the kept choices for `name`, a parameter the script does not declare any more.
    pub fn remove_param(&mut self, name: &str) {
        if !self.is_declared(name) {
            self.params.retain(|param| param.name != name);
        }
    }

    /// Drops every choice of the scope: declared parameters go back to the script's default and
    /// the kept choices of dropped parameters are removed.
    pub fn clear_all(&mut self) {
        for param in &mut self.params {
            param.clear_default();
        }
        let shown = &self.shown;
        self.params
            .retain(|param| shown.iter().any(|field| field.name == param.name));
    }

    /// Why a default cannot be saved.
    pub fn error(&self) -> Option<String> {
        self.params.iter().find_map(ParamDraft::error)
    }

    /// The scope to save: `None` when it chooses nothing; a default the declaration refuses is
    /// the error.
    pub fn to_scope(&self) -> Result<Option<ScriptScope>, String> {
        let parameters = self
            .params
            .iter()
            .map(ParamDraft::to_override)
            .collect::<Result<Vec<_>, _>>()?;
        Ok(Self::compacted(Some(ScriptScope {
            target: self.target,
            parameters,
        })))
    }

    /// How many parameters have a default for the scope.
    pub fn count(&self) -> usize {
        self.to_scope()
            .ok()
            .flatten()
            .map_or(0, |scope| scope.parameters.len())
    }

    /// Whether saving would change the scope; a draft with a refused value counts as changed.
    pub fn is_dirty(&self) -> bool {
        self.to_scope().map_or(true, |scope| scope != self.loaded)
    }

    /// `scope` was saved (or loaded): the draft starts from it again.
    pub fn saved(&mut self, scope: Option<ScriptScope>) {
        let scope = Self::compacted(scope);
        let chosen = scope.as_ref().map_or(&[][..], |scope| &scope.parameters);
        let mut params: Vec<ParamDraft> = chosen
            .iter()
            .map(
                |saved| match self.shown.iter().find(|field| field.name == saved.name) {
                    Some(field) => ParamDraft::declared(field, Some(saved)),
                    None => ParamDraft::undeclared(saved),
                },
            )
            .collect();
        for field in &self.shown {
            if !params.iter().any(|param| param.name == field.name) {
                params.push(ParamDraft::declared(field, None));
            }
        }
        self.params = params;
        self.loaded = scope;
    }

    /// `scope` without the parameters that choose nothing; `None` when none is left.
    fn compacted(scope: Option<ScriptScope>) -> Option<ScriptScope> {
        let mut scope = scope?;
        scope.parameters.retain(|param| !param.is_empty());
        (!scope.parameters.is_empty()).then_some(scope)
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
    /// The scoped defaults: every saved scope, then the ones opened since.
    scopes: Vec<ScopeDraft>,
    /// The scope the Default value controls edit; `None` is the script's own defaults.
    selected: Option<ScopeTarget>,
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
            scopes: Vec::new(),
            selected: None,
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

    /// Applies `edit` to the Default value control of `name`, of the selected scope when there
    /// is one.
    pub fn edit_default(&mut self, name: &str, edit: Edit) {
        if let Some(scope) = self.selected_mut() {
            scope.edit_default(name, edit);
        } else if let Some(param) = self.param_mut(name) {
            param.edit_default(edit);
        }
    }

    /// Drops the user's default for `name`: runs use the declared one, or the one the scope
    /// inherits.
    pub fn clear_default(&mut self, name: &str) {
        if let Some(scope) = self.selected_mut() {
            scope.clear_default(name);
        } else if let Some(param) = self.param_mut(name) {
            param.clear_default();
        }
    }

    /// Turns Use default off for `name`, in the selected scope when there is one.
    pub fn start_override(&mut self, name: &str) {
        if let Some(scope) = self.selected_mut() {
            scope.start_override(name);
        } else if let Some(param) = self.param_mut(name) {
            param.start_override();
        }
    }

    /// Changes the draft of parameter `name` with `change`, of the selected scope when there is
    /// one.
    fn edit_param(&mut self, name: &str, change: impl FnOnce(&mut ParamDraft)) {
        let param = if self.selected.is_some() {
            self.selected_mut().and_then(|scope| scope.param_mut(name))
        } else {
            self.param_mut(name)
        };
        if let Some(param) = param {
            change(param);
        }
    }

    /// Takes the default of `name` from `source`.
    pub fn set_source(&mut self, name: &str, source: ParamSource) {
        self.edit_param(name, |param| param.set_source(source));
    }

    /// Reads the default of `name` from the vault entry `entry`.
    pub fn set_vault_entry(&mut self, name: &str, entry: Option<CredentialRef>) {
        self.edit_param(name, |param| param.set_vault_entry(entry));
    }

    /// Reads the default of `name` from `field` of the picked vault entry.
    pub fn set_vault_field(&mut self, name: &str, field: VaultField) {
        self.edit_param(name, |param| param.set_vault_field(field));
    }

    /// The scope the Default value controls edit; `None` is the script's own defaults.
    pub fn selected(&self) -> Option<ScopeTarget> {
        self.selected
    }

    /// The draft of the selected scope.
    pub fn selected_scope(&self) -> Option<&ScopeDraft> {
        let target = self.selected?;
        self.scopes.iter().find(|scope| scope.target == target)
    }

    fn selected_mut(&mut self) -> Option<&mut ScopeDraft> {
        let target = self.selected?;
        self.scopes.iter_mut().find(|scope| scope.target == target)
    }

    /// Makes the Default value controls edit `target`'s defaults, or the script's own for
    /// `None`. What was typed for another scope stays in its draft.
    pub fn select_scope(&mut self, target: Option<ScopeTarget>) {
        if let Some(target) = target
            && !self.scopes.iter().any(|scope| scope.target == target)
        {
            self.scopes.push(self.scope_draft(target, None));
        }
        self.selected = target;
    }

    /// The scopes that have defaults, as drafted, in saved order and then in the order they
    /// were opened.
    pub fn scoped_defaults(&self) -> impl Iterator<Item = (ScopeTarget, usize)> + '_ {
        self.scopes
            .iter()
            .map(|scope| (scope.target, scope.count()))
            .filter(|(_, count)| *count > 0)
    }

    /// Drops every default of `target`.
    pub fn remove_scope(&mut self, target: ScopeTarget) {
        self.scopes.retain(|scope| scope.target != target);
        if self.selected == Some(target) {
            self.selected = None;
        }
    }

    fn scope_draft(&self, target: ScopeTarget, saved: Option<&ScriptScope>) -> ScopeDraft {
        ScopeDraft::new(target, &self.fields, saved, &self.loaded)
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

    /// Whether every value fits its declaration and changed triggers can be saved.
    pub fn is_valid(&self) -> bool {
        self.params.iter().all(|param| param.to_override().is_ok())
            && self.scopes.iter().all(|scope| scope.to_scope().is_ok())
            && !self.schedule.blocks_save()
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
        entry.scopes = self
            .scopes
            .iter()
            .map(ScopeDraft::to_scope)
            .collect::<Result<Vec<_>, _>>()
            .ok()?
            .into_iter()
            .flatten()
            .collect();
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
        self.scopes = self
            .loaded
            .scopes
            .iter()
            .map(|saved| self.scope_draft(saved.target, Some(saved)))
            .collect();
        if let Some(target) = self.selected {
            self.select_scope(Some(target));
        }
    }

    fn compacted(mut entry: ScriptEntry) -> ScriptEntry {
        entry.parameters.retain(|param| !param.is_empty());
        for scope in &mut entry.scopes {
            scope.parameters.retain(|param| !param.is_empty());
        }
        entry.scopes.retain(|scope| !scope.is_empty());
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

/// Where the editor of a session or protocol profile saves the scoped defaults of a script.
pub trait ScopeStore: Send + Sync {
    /// The choices the settings file holds now.
    fn read(&self) -> LoadedSettings;

    /// Replaces the defaults `target` has for `identity` with `scope`, or removes them for
    /// `None`; every other choice for the script stays as the file holds it now (blocking: call
    /// it off the UI thread). The text of an error says why nothing was written.
    fn save_scope(
        &self,
        identity: &ScriptIdentity,
        target: ScopeTarget,
        scope: Option<ScriptScope>,
    ) -> Result<(), String>;
}

impl ScopeStore for ScriptSettings {
    fn read(&self) -> LoadedSettings {
        self.load()
    }

    fn save_scope(
        &self,
        identity: &ScriptIdentity,
        target: ScopeTarget,
        scope: Option<ScriptScope>,
    ) -> Result<(), String> {
        self.update(identity, |current| {
            current.scopes.retain(|saved| saved.target != target);
            current.scopes.extend(scope);
        })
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

    fn session() -> ScopeTarget {
        ScopeTarget::Session(transitus_core::model::SessionId::random())
    }

    fn profile() -> ScopeTarget {
        ScopeTarget::Profile(transitus_core::model::ProtocolProfileId::random())
    }

    fn scoped_default(
        entry: &ScriptEntry,
        target: ScopeTarget,
        name: &str,
    ) -> Option<DefaultValue> {
        entry
            .scope(target)?
            .parameters
            .iter()
            .find(|param| param.name == name)
            .and_then(|param| param.default.clone())
    }

    fn scoped_entry(target: ScopeTarget, name: &str, value: DefaultValue) -> ScriptEntry {
        let mut entry = ScriptEntry::default();
        entry.scope_mut(target).parameters.push(ParamOverride {
            name: name.into(),
            default: Some(value),
            secret: None,
            vault: None,
        });
        entry
    }

    #[test]
    fn switching_scope_keeps_what_was_typed_for_each_scope() {
        let (lab, edge) = (session(), profile());
        let mut draft = draft(ScriptEntry::default());

        draft.select_scope(Some(lab));
        draft.edit_default("count", Edit::Text("5".into()));
        draft.select_scope(Some(edge));
        draft.edit_default("count", Edit::Text("6".into()));
        draft.select_scope(None);
        draft.edit_default("count", Edit::Text("2".into()));
        draft.select_scope(Some(lab));

        assert_eq!(draft.selected(), Some(lab));
        let entry = draft.to_entry().expect("valid");
        assert_eq!(
            scoped_default(&entry, lab, "count"),
            Some(DefaultValue::Integer(5))
        );
        assert_eq!(
            scoped_default(&entry, edge, "count"),
            Some(DefaultValue::Integer(6))
        );
        assert_eq!(
            entry.parameter("count").and_then(|p| p.default.clone()),
            Some(DefaultValue::Integer(2)),
            "the script's own default is a separate scope"
        );
    }

    #[test]
    fn opening_a_scope_without_a_value_is_not_a_change() {
        let mut draft = draft(ScriptEntry::default());

        draft.select_scope(Some(session()));

        assert!(!draft.is_dirty());
        assert_eq!(draft.to_entry(), Some(ScriptEntry::default()));
    }

    #[test]
    fn a_scope_shows_the_default_it_inherits_and_saves_nothing_for_it() {
        let mut entry = ScriptEntry::default();
        entry.parameter_mut("count").default = Some(DefaultValue::Integer(5));
        let mut draft = draft(entry);

        draft.select_scope(Some(session()));

        let input = draft
            .selected_scope()
            .and_then(|scope| scope.param("count"))
            .and_then(ParamDraft::default_input)
            .expect("a control");
        assert!(!input.is_chosen());
        assert_eq!(
            input.standing(),
            Standing::Ready(Some(FormValue::Integer(5))),
            "the script's own default, not the declared 3"
        );
        assert!(!draft.is_dirty());
    }

    #[test]
    fn a_scoped_secret_parameter_has_no_control() {
        let mut draft = draft(ScriptEntry::default());
        draft.select_scope(Some(session()));

        let scope = draft.selected_scope().expect("scope");

        assert!(scope.param("token").is_none());
        assert!(scope.param("folder").is_some());
    }

    #[test]
    fn a_scoped_default_the_declaration_refuses_blocks_saving_with_the_field_error() {
        let mut draft = draft(ScriptEntry::default());
        draft.select_scope(Some(session()));

        draft.edit_default("count", Edit::Text("12".into()));

        let error = draft
            .selected_scope()
            .and_then(ScopeDraft::error)
            .expect("an error");
        assert!(error.contains("out of range"), "{error}");
        assert!(!draft.is_valid());
        assert_eq!(draft.to_entry(), None);
        assert!(draft.is_dirty());

        draft.edit_default("count", Edit::Text("8".into()));
        assert!(draft.is_valid());
    }

    #[test]
    fn clearing_a_scoped_default_removes_the_override() {
        let lab = session();
        let mut draft = draft(scoped_entry(lab, "count", DefaultValue::Integer(5)));
        draft.select_scope(Some(lab));
        assert_eq!(
            scoped_default(&draft.to_entry().expect("valid"), lab, "count"),
            Some(DefaultValue::Integer(5))
        );

        draft.clear_default("count");

        let saved = draft.to_entry().expect("valid");
        assert!(saved.scope(lab).is_none(), "an empty scope is not saved");
        assert!(draft.is_dirty());
    }

    #[test]
    fn removing_a_scope_drops_its_defaults_and_reset_brings_them_back() {
        let (lab, edge) = (session(), profile());
        let mut entry = scoped_entry(lab, "folder", DefaultValue::Text("/x".into()));
        entry.scope_mut(edge).parameters.push(ParamOverride {
            name: "folder".into(),
            default: Some(DefaultValue::Text("/y".into())),
            secret: None,
            vault: None,
        });
        let mut draft = draft(entry.clone());
        assert_eq!(
            draft.scoped_defaults().collect::<Vec<_>>(),
            [(lab, 1), (edge, 1)]
        );

        draft.remove_scope(lab);

        assert_eq!(draft.scoped_defaults().collect::<Vec<_>>(), [(edge, 1)]);
        let saved = draft.to_entry().expect("valid");
        assert!(saved.scope(lab).is_none());
        assert!(saved.scope(edge).is_some());
        assert!(draft.is_dirty());

        draft.reset();
        assert_eq!(draft.to_entry(), Some(entry));
    }

    #[test]
    fn a_scoped_default_for_a_parameter_the_script_dropped_is_kept_until_removed() {
        let lab = session();
        let entry = scoped_entry(lab, "ghost", DefaultValue::Integer(1));
        let mut draft = draft(entry.clone());

        assert!(!draft.is_dirty());
        assert_eq!(draft.to_entry(), Some(entry));
        assert_eq!(draft.scoped_defaults().collect::<Vec<_>>(), [(lab, 1)]);

        draft.remove_scope(lab);
        assert!(draft.to_entry().expect("valid").scopes.is_empty());
    }

    mod vault_bound {
        use super::*;

        fn vault(entry: CredentialRef, field: VaultField) -> Option<VaultRef> {
            Some(VaultRef { entry, field })
        }

        #[test]
        fn a_vault_source_saves_the_entry_and_field_in_place_of_the_default() {
            let id = CredentialRef::random();
            let mut draft = draft(loaded());

            draft.set_source("folder", ParamSource::Vault);
            assert_eq!(
                draft.param("folder").and_then(ParamDraft::error).as_deref(),
                Some(strings::SCRIPT_PROPS_VAULT_INCOMPLETE)
            );
            assert!(draft.to_entry().is_none(), "nothing incomplete is saved");
            draft.set_vault_entry("folder", Some(id));
            draft.set_vault_field("folder", VaultField::Custom("Site".into()));

            let saved = draft.to_entry().expect("valid");
            let folder = saved.parameter("folder").expect("folder");
            assert_eq!(folder.default, None, "the vault field replaces the default");
            assert_eq!(folder.vault, vault(id, VaultField::Custom("Site".into())));
            assert!(saved.check().is_ok());

            draft.set_source("folder", ParamSource::Literal);
            assert_eq!(
                saved_default(&draft, "folder"),
                Some(DefaultValue::Text("/srv".into())),
                "the typed default comes back"
            );
            assert_eq!(
                draft
                    .to_entry()
                    .expect("valid")
                    .parameter("folder")
                    .and_then(|p| p.vault.clone()),
                None
            );
        }

        #[test]
        fn a_saved_vault_field_loads_as_the_vault_source_and_clear_drops_it() {
            let id = CredentialRef::random();
            let mut entry = ScriptEntry::default();
            entry.parameter_mut("folder").vault = vault(id, VaultField::Host);
            let mut draft = draft(entry.clone());

            assert!(!draft.is_dirty());
            assert_eq!(draft.to_entry(), Some(entry));
            let param = draft.param("folder").expect("folder");
            assert_eq!(param.source(), ParamSource::Vault);
            assert_eq!(param.vault().entry, Some(id));
            assert!(param.has_default());

            draft.clear_default("folder");

            assert_eq!(
                draft.param("folder").map(ParamDraft::source),
                Some(ParamSource::Literal)
            );
            assert!(
                draft
                    .to_entry()
                    .expect("valid")
                    .parameter("folder")
                    .is_none()
            );
        }

        #[test]
        fn a_secret_parameter_takes_no_vault_source_and_a_scope_takes_its_own() {
            let id = CredentialRef::random();
            let lab = session();
            let mut draft = draft(ScriptEntry::default());

            draft.set_source("token", ParamSource::Vault);
            draft.select_scope(Some(lab));
            draft.set_source("folder", ParamSource::Vault);
            draft.set_vault_entry("folder", Some(id));
            draft.set_vault_field("folder", VaultField::Username);

            let saved = draft.to_entry().expect("valid");
            assert_eq!(
                draft.param("token").map(ParamDraft::source),
                Some(ParamSource::Literal)
            );
            assert!(
                saved.parameter("folder").is_none(),
                "the script's own stays"
            );
            assert_eq!(
                saved.scope(lab).expect("scope").parameters[0].vault,
                vault(id, VaultField::Username)
            );
        }

        #[test]
        fn typing_a_value_replaces_the_vault_field() {
            let mut entry = ScriptEntry::default();
            entry.parameter_mut("folder").vault = vault(CredentialRef::random(), VaultField::Host);
            let mut draft = draft(entry);

            draft.edit_default("folder", Edit::Text("/typed".into()));

            let saved = draft.to_entry().expect("valid");
            let folder = saved.parameter("folder").expect("folder");
            assert_eq!(
                (folder.default.clone(), folder.vault.clone()),
                (Some(DefaultValue::Text("/typed".into())), None)
            );
        }
    }
}
