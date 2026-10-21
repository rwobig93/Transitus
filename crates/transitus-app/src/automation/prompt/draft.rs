//! What the user has typed or picked in a script's dialog so far, and the answer it adds up to.
//!
//! A [`Draft`] never decides what is acceptable on its own: a value is checked with the same
//! rules the API applies to the answer ([`FormField::check_answer`], [`UiPrompt::answer`]), so
//! the dialog offers OK exactly when the script would accept the result.
//!
//! A typed secret (`ui.secret`, a `secret` form field) is held in a [`SecretField`], wiped when
//! it changes and when the dialog goes, and leaves the draft only inside the answer.

use std::collections::BTreeMap;
use std::fmt;

use iced::widget::text_editor;
use transitus_script::api::{
    ChecklistRequest, ChoiceOption, FormField, FormFieldType, FormValue, InputRequest, SecretRules,
    SecretValue, UiAnswer, UiOption, UiPrompt,
};

use crate::dialogs::secret_field::SecretField;
use crate::strings;

/// More options than this get a filter box even when the script did not ask for one.
pub const FILTER_FROM: usize = 12;

/// The state of one dialog.
pub enum Draft {
    Confirm,
    Choose,
    Select {
        filter: String,
        picked: Option<String>,
    },
    /// One flag per option, in option order.
    Checklist(Vec<bool>),
    Input {
        field: FormField,
        entry: Entry,
    },
    /// One entry per field, in field order.
    Form(Vec<Entry>),
    /// A `ui.secret`: the secret, and the second typing of it when the script asks to confirm.
    Secret {
        typed: SecretField,
        again: Option<SecretField>,
    },
}

/// An edit of one entry of an input or a form, or of field 0 (the secret) or 1 (its second
/// typing) of a `ui.secret`.
#[derive(Clone)]
pub enum Edit {
    Text(String),
    /// What a secret field now holds; `Debug` never prints it.
    Secret(String),
    Editor(text_editor::Action),
    Check(bool),
    Pick(String),
    Toggle(usize, bool),
}

impl fmt::Debug for Edit {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Text(text) => f.debug_tuple("Text").field(text).finish(),
            Self::Secret(_) => f.write_str("Secret(<redacted>)"),
            Self::Editor(action) => f.debug_tuple("Editor").field(action).finish(),
            Self::Check(checked) => f.debug_tuple("Check").field(checked).finish(),
            Self::Pick(value) => f.debug_tuple("Pick").field(value).finish(),
            Self::Toggle(index, checked) => {
                f.debug_tuple("Toggle").field(index).field(checked).finish()
            }
        }
    }
}

impl Edit {
    /// Typing changes what is written, not what is chosen, so it is not held back while the
    /// dialog is new.
    pub fn is_typing(&self) -> bool {
        matches!(self, Self::Text(_) | Self::Secret(_) | Self::Editor(_))
    }
}

/// How an entry stands against its field.
#[derive(Clone, Debug, PartialEq)]
pub enum Standing {
    /// Fine; the value is absent for an optional field left empty.
    Ready(Option<FormValue>),
    /// A required field has no value yet.
    Missing,
    /// The entry breaks a rule of its field; the text says which.
    Invalid(String),
}

/// The control state of one field.
pub enum Entry {
    Text(String),
    Lines(text_editor::Content),
    Check(bool),
    Pick(Option<String>),
    /// One flag per choice, in choice order.
    Many(Vec<bool>),
    /// A `secret` field: it never has a default.
    Secret(SecretField),
}

impl Entry {
    pub fn of(field: &FormField) -> Self {
        let default = field.default.as_ref();
        let default_text = || default.map(FormValue::to_arg).unwrap_or_default();
        match field.field_type {
            FormFieldType::String if field.multiline == Some(true) => {
                Self::Lines(text_editor::Content::with_text(&default_text()))
            }
            FormFieldType::String | FormFieldType::Integer | FormFieldType::Number => {
                Self::Text(default_text())
            }
            FormFieldType::Boolean => Self::Check(matches!(default, Some(FormValue::Bool(true)))),
            FormFieldType::Choice => Self::Pick(match default {
                Some(FormValue::Text(value)) => Some(value.clone()),
                _ => None,
            }),
            FormFieldType::Multichoice => {
                let chosen: &[String] = match default {
                    Some(FormValue::List(values)) => values,
                    _ => &[],
                };
                Self::Many(
                    field
                        .choices
                        .iter()
                        .flatten()
                        .map(|choice| chosen.contains(&choice.value))
                        .collect(),
                )
            }
            FormFieldType::Secret => Self::Secret(SecretField::default()),
        }
    }

    pub fn apply(&mut self, edit: Edit) {
        match (self, edit) {
            (Self::Text(text), Edit::Text(new)) => *text = new,
            (Self::Lines(content), Edit::Editor(action)) => content.perform(action),
            (Self::Check(checked), Edit::Check(new)) => *checked = new,
            (Self::Pick(picked), Edit::Pick(value)) => *picked = Some(value),
            (Self::Secret(typed), Edit::Secret(new)) => typed.set(new),
            (Self::Many(flags), Edit::Toggle(index, checked)) => {
                if let Some(flag) = flags.get_mut(index) {
                    *flag = checked;
                }
            }
            _ => {}
        }
    }

    /// The value the entry stands for, before the field's rules are applied.
    fn value(&self, field: &FormField) -> Result<Option<FormValue>, String> {
        Ok(match self {
            Self::Text(text) => match field.field_type {
                FormFieldType::Integer if text.trim().is_empty() => None,
                FormFieldType::Integer => {
                    Some(FormValue::Integer(text.trim().parse().map_err(|_| {
                        strings::SCRIPT_PROMPT_NOT_A_WHOLE_NUMBER.to_owned()
                    })?))
                }
                FormFieldType::Number if text.trim().is_empty() => None,
                FormFieldType::Number => {
                    Some(FormValue::Number(text.trim().parse().map_err(|_| {
                        strings::SCRIPT_PROMPT_NOT_A_NUMBER.to_owned()
                    })?))
                }
                _ => Some(FormValue::Text(text.clone())),
            },
            Self::Lines(content) => Some(FormValue::Text(Self::lines_text(content))),
            Self::Check(checked) => Some(FormValue::Bool(*checked)),
            Self::Pick(picked) => picked.clone().map(FormValue::Text),
            Self::Many(flags) => Some(FormValue::List(
                field
                    .choices
                    .iter()
                    .flatten()
                    .zip(flags)
                    .filter(|(_, checked)| **checked)
                    .map(|(choice, _)| choice.value.clone())
                    .collect(),
            )),
            // A secret is never a plain value; see `Entry::secret`.
            Self::Secret(_) => None,
        })
    }

    /// The typed secret of a `secret` field that has one.
    fn secret(&self) -> Option<&SecretField> {
        match self {
            Self::Secret(typed) if !typed.is_empty() => Some(typed),
            _ => None,
        }
    }

    /// The editor's text without the line break the editor ends it with.
    fn lines_text(content: &text_editor::Content) -> String {
        let text = content.text();
        text.strip_suffix('\n').unwrap_or(&text).to_owned()
    }

    /// Checks the entry against `field`: the field's own rules decide.
    pub fn standing(&self, field: &FormField) -> Standing {
        if let Self::Secret(typed) = self {
            return secret_standing(typed, field.secret_rules());
        }
        let value = match self.value(field) {
            Ok(value) => value,
            Err(message) => return Standing::Invalid(message),
        };
        let required = field.required == Some(true);
        let empty = match &value {
            None => true,
            Some(FormValue::Text(text)) => text.is_empty(),
            Some(FormValue::List(items)) => items.is_empty(),
            Some(_) => false,
        };
        match value {
            _ if required && empty => Standing::Missing,
            None => Standing::Ready(None),
            Some(value) => match field.check_answer(&value) {
                Ok(value) => Standing::Ready(Some(value)),
                Err(error) => {
                    let prefix = format!("`{}`: ", field.name);
                    let message = error.message;
                    Standing::Invalid(
                        message
                            .strip_prefix(&prefix)
                            .map_or_else(|| message.clone(), str::to_owned),
                    )
                }
            },
        }
    }
}

/// How a typed secret stands against `rules`, checked in place; a message never repeats it.
fn secret_standing(typed: &SecretField, rules: SecretRules) -> Standing {
    if typed.is_empty() {
        return if rules.min_length > 0 {
            Standing::Missing
        } else {
            Standing::Ready(None)
        };
    }
    match rules.check(typed.expose_secret()) {
        Ok(()) => Standing::Ready(None),
        Err(error) => Standing::Invalid(error.message),
    }
}

impl Draft {
    /// The starting state of the dialog for `prompt`: its defaults and checked options.
    pub fn of(prompt: &UiPrompt) -> Self {
        match prompt {
            UiPrompt::Confirm(_) => Self::Confirm,
            UiPrompt::Choose(_) => Self::Choose,
            UiPrompt::Select(request) => Self::Select {
                filter: String::new(),
                picked: request.default.clone(),
            },
            UiPrompt::Checklist(request) => Self::Checklist(
                request
                    .options
                    .iter()
                    .map(|option| option.checked == Some(true))
                    .collect(),
            ),
            UiPrompt::Input(request) => {
                let field = Self::input_field(request);
                Self::Input {
                    entry: Entry::of(&field),
                    field,
                }
            }
            UiPrompt::Form(request) => Self::Form(request.fields.iter().map(Entry::of).collect()),
            UiPrompt::Secret(request) => Self::Secret {
                typed: SecretField::default(),
                again: request.confirm.then(SecretField::default),
            },
        }
    }

    /// How the secret of a `ui.secret` stands: against the request's rules, then against its
    /// second typing.
    pub fn secret_standing(&self, prompt: &UiPrompt) -> Option<Standing> {
        let (Self::Secret { typed, again }, UiPrompt::Secret(request)) = (self, prompt) else {
            return None;
        };
        let standing = secret_standing(typed, request.rules());
        Some(match again {
            Some(again) if standing == Standing::Ready(None) && !again.matches(typed) => {
                if again.is_empty() {
                    Standing::Missing
                } else {
                    Standing::Invalid(strings::SCRIPT_PROMPT_SECRET_MISMATCH.to_owned())
                }
            }
            _ => standing,
        })
    }

    /// The rules of an input's answer as one string field, the same ones the API checks it by.
    fn input_field(request: &InputRequest) -> FormField {
        FormField {
            name: "value".into(),
            field_type: FormFieldType::String,
            label: None,
            description: None,
            default: request.default.clone().map(FormValue::Text),
            required: None,
            choices: None,
            min: None,
            max: None,
            pattern: request.pattern.clone(),
            max_length: request.max_length,
            multiline: request.multiline.then_some(true),
        }
    }

    /// The field an input asks for.
    pub fn input(&self) -> Option<(&FormField, &Entry)> {
        match self {
            Self::Input { field, entry } => Some((field, entry)),
            _ => None,
        }
    }

    /// The answer the dialog adds up to, or `None` while something is missing or breaks a rule.
    /// A confirm has no such answer: its buttons answer.
    pub fn answer(&self, prompt: &UiPrompt) -> Option<UiAnswer> {
        let answer = match (self, prompt) {
            (Self::Select { picked, .. }, _) => UiAnswer::Select(picked.clone()?),
            (Self::Checklist(flags), UiPrompt::Checklist(request)) => {
                UiAnswer::Checklist(Self::checked_values(request, flags))
            }
            (Self::Input { field, entry }, _) => match entry.standing(field) {
                Standing::Ready(Some(FormValue::Text(text))) => UiAnswer::Input(text),
                _ => return None,
            },
            (Self::Form(entries), UiPrompt::Form(request)) => {
                let mut values = BTreeMap::new();
                let mut secrets = BTreeMap::new();
                for (field, entry) in request.fields.iter().zip(entries) {
                    match entry.standing(field) {
                        Standing::Ready(Some(value)) => {
                            values.insert(field.name.clone(), value);
                        }
                        Standing::Ready(None) => {}
                        Standing::Missing | Standing::Invalid(_) => return None,
                    }
                    if let Some(typed) = entry.secret() {
                        secrets.insert(field.name.clone(), SecretValue::new(typed.to_secret()));
                    }
                }
                UiAnswer::Form { values, secrets }
            }
            (Self::Secret { typed, .. }, UiPrompt::Secret(_)) => {
                if self.secret_standing(prompt) != Some(Standing::Ready(None)) {
                    return None;
                }
                UiAnswer::Secret(SecretValue::new(typed.to_secret()))
            }
            _ => return None,
        };
        prompt.accepts(&answer).then_some(answer)
    }

    fn checked_values(request: &ChecklistRequest, flags: &[bool]) -> Vec<String> {
        request
            .options
            .iter()
            .zip(flags)
            .filter(|(_, checked)| **checked)
            .map(|(option, _)| option.value.clone())
            .collect()
    }

    /// Sets the filter of a selection. A pick the filter hides is dropped, so what OK would
    /// answer is always on screen.
    pub fn set_filter(&mut self, prompt: &UiPrompt, text: String) {
        let Self::Select { filter, picked } = self else {
            return;
        };
        *filter = text;
        let UiPrompt::Select(request) = prompt else {
            return;
        };
        let shown = Self::shown(&request.options, filter);
        if picked
            .as_ref()
            .is_some_and(|value| !shown.iter().any(|option| &option.value == value))
        {
            *picked = None;
        }
    }

    /// The options a filter lets through, in option order.
    pub fn shown<'a>(options: &'a [ChoiceOption], filter: &str) -> Vec<&'a ChoiceOption> {
        let needle = filter.trim().to_lowercase();
        options
            .iter()
            .filter(|option| {
                needle.is_empty()
                    || option.value.to_lowercase().contains(&needle)
                    || option
                        .label
                        .as_deref()
                        .is_some_and(|label| label.to_lowercase().contains(&needle))
                    || option
                        .description
                        .as_deref()
                        .is_some_and(|text| text.to_lowercase().contains(&needle))
            })
            .collect()
    }

    /// Picks `value` in a selection when it is offered and enabled.
    pub fn pick(&mut self, prompt: &UiPrompt, value: &str) {
        let (Self::Select { picked, .. }, UiPrompt::Select(request)) = (self, prompt) else {
            return;
        };
        if request
            .options
            .iter()
            .any(|option| option.value() == value && option.disabled != Some(true))
        {
            *picked = Some(value.to_owned());
        }
    }

    /// Moves the pick of a selection to the next (`forward`) or previous enabled option that
    /// the filter shows; with no pick, the first or last.
    pub fn step(&mut self, prompt: &UiPrompt, forward: bool) {
        let (Self::Select { filter, picked }, UiPrompt::Select(request)) = (&mut *self, prompt)
        else {
            return;
        };
        let enabled: Vec<&ChoiceOption> = Self::shown(&request.options, filter)
            .into_iter()
            .filter(|option| option.disabled != Some(true))
            .collect();
        let at = picked
            .as_ref()
            .and_then(|value| enabled.iter().position(|option| &option.value == value));
        let next = match (at, forward) {
            (Some(at), true) => (at + 1).min(enabled.len().saturating_sub(1)),
            (Some(at), false) => at.saturating_sub(1),
            (None, true) => 0,
            (None, false) => enabled.len().saturating_sub(1),
        };
        if let Some(option) = enabled.get(next) {
            *picked = Some(option.value.clone());
        }
    }

    /// Checks or unchecks option `index` of a checklist, unless it is disabled.
    pub fn toggle(&mut self, prompt: &UiPrompt, index: usize, checked: bool) {
        let (Self::Checklist(flags), UiPrompt::Checklist(request)) = (self, prompt) else {
            return;
        };
        if request
            .options
            .get(index)
            .is_some_and(|option| option.disabled != Some(true))
            && let Some(flag) = flags.get_mut(index)
        {
            *flag = checked;
        }
    }

    /// Checks or unchecks every enabled option of a checklist.
    pub fn check_all(&mut self, prompt: &UiPrompt, checked: bool) {
        let (Self::Checklist(flags), UiPrompt::Checklist(request)) = (self, prompt) else {
            return;
        };
        for (flag, option) in flags.iter_mut().zip(&request.options) {
            if option.disabled != Some(true) {
                *flag = checked;
            }
        }
    }

    /// Applies an edit to entry `index` of an input (index 0) or a form, or to the secret
    /// (index 0) or its second typing (index 1) of a `ui.secret`.
    pub fn edit(&mut self, index: usize, edit: Edit) {
        match (self, edit) {
            (Self::Input { entry, .. }, edit) if index == 0 => entry.apply(edit),
            (Self::Form(entries), edit) => {
                if let Some(entry) = entries.get_mut(index) {
                    entry.apply(edit);
                }
            }
            (Self::Secret { typed, again }, Edit::Secret(new)) => match (index, again) {
                (0, _) => typed.set(new),
                (1, Some(again)) => again.set(new),
                _ => {}
            },
            _ => {}
        }
    }
}
