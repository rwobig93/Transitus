//! What a `ui.*` request asks the host and what the host answers. [`super::Api`] validates a
//! prompt before the host sees it, answers it itself in an unattended run, and checks the
//! host's answer against the prompt before the script gets it, so a script only ever receives
//! a value it offered or one that passes its own rules. A typed secret (`ui.secret`, a `secret`
//! form field) never becomes part of the script's answer: once checked it goes to the run's
//! secret store, and the answer carries the handle the store gives back.

use std::collections::{BTreeMap, HashSet};
use std::time::Duration;

use serde::Serialize;
use serde_json::{Value, json};

use super::error::{ApiError, ErrorKind};
use super::model::TabId;
use super::request::{
    Checked, ChecklistRequest, ChooseRequest, ConfirmRequest, Confirmed, FormAnswer, FormRequest,
    InputRequest, Picked, SecretAnswer, SecretRequest, SelectRequest,
};
use super::ui::{
    CheckOption, ChoiceOption, ChooseButton, FormField, FormFieldType, FormValue, MAX_LABEL,
    MAX_MESSAGE, MAX_SECRET_BYTES, MAX_TIMEOUT_MS, MAX_TITLE, PlainText, SecretHandle, SecretValue,
    UiOption,
};

/// One question for the user, as the script sent it. Its text is not cleaned yet: whoever
/// draws it passes every string through [`PlainText::clean`].
#[derive(Clone, Debug, PartialEq)]
pub enum UiPrompt {
    Confirm(ConfirmRequest),
    Select(SelectRequest),
    Choose(ChooseRequest),
    Checklist(ChecklistRequest),
    Input(InputRequest),
    Form(FormRequest),
    Secret(SecretRequest),
}

/// The host's answer to a [`UiPrompt`], of the prompt's own kind, or [`UiAnswer::Dismissed`]
/// when the user closed the dialog without answering (No for a confirm). `Debug` never shows a
/// typed secret.
#[derive(Clone, Debug, PartialEq)]
pub enum UiAnswer {
    Dismissed,
    Confirm(bool),
    /// The value of the picked option.
    Select(String),
    /// The value of the pressed button.
    Choose(String),
    /// The values of the checked options.
    Checklist(Vec<String>),
    Input(String),
    Form {
        /// One value per field that has one, by field name; never a `secret` field.
        values: BTreeMap<String, FormValue>,
        /// What was typed into each `secret` field that has a value, by field name.
        secrets: BTreeMap<String, SecretValue>,
    },
    /// What was typed into a `ui.secret` dialog.
    Secret(SecretValue),
}

impl UiAnswer {
    /// A form answer without typed secrets.
    pub fn form(values: BTreeMap<String, FormValue>) -> Self {
        Self::Form {
            values,
            secrets: BTreeMap::new(),
        }
    }

    fn kind(&self) -> &'static str {
        match self {
            Self::Dismissed => "dismissed",
            Self::Confirm(_) => "confirm",
            Self::Select(_) => "select",
            Self::Choose(_) => "choose",
            Self::Checklist(_) => "checklist",
            Self::Input(_) => "input",
            Self::Form { .. } => "form",
            Self::Secret(_) => "secret",
        }
    }
}

/// Stores typed secrets for the calling run and returns their handles, in order; all or none.
pub type SecretKeeper<'a> = dyn FnMut(Vec<SecretValue>) -> Result<Vec<SecretHandle>, ApiError> + 'a;

/// Where a checked answer has a typed secret, to be replaced by the handle the run's store
/// gives for it.
enum SecretSlot {
    /// `handle` of a `ui.secret` answer.
    Answer,
    /// `values.<name>` of a `ui.form` answer.
    Field(String),
}

/// An answer checked against its prompt: the script's result, still without the handles of the
/// typed secrets it holds.
struct CheckedAnswer {
    result: Value,
    secrets: Vec<(SecretSlot, SecretValue)>,
}

impl CheckedAnswer {
    fn plain(result: Value) -> Self {
        Self {
            result,
            secrets: Vec::new(),
        }
    }

    /// The result with a handle from `keep` in place of every typed secret.
    fn finish(self, keep: &mut SecretKeeper<'_>) -> Result<Value, ApiError> {
        let Self {
            mut result,
            secrets,
        } = self;
        if secrets.is_empty() {
            return Ok(result);
        }
        let (slots, values): (Vec<_>, Vec<_>) = secrets.into_iter().unzip();
        let handles = keep(values)?;
        if handles.len() != slots.len() {
            return Err(ApiError::new(
                ErrorKind::Unavailable,
                "the secret store gave the wrong number of handles",
            ));
        }
        for (slot, handle) in slots.into_iter().zip(handles) {
            let id = Value::String(handle.expose_id().to_owned());
            match slot {
                SecretSlot::Answer => result["handle"] = id,
                SecretSlot::Field(name) => result["values"][name] = id,
            }
        }
        Ok(result)
    }
}

/// The fields every prompt kind has.
struct Frame<'a> {
    title: Option<&'a str>,
    message: Option<&'a str>,
    tab: Option<TabId>,
    timeout_ms: Option<u64>,
}

impl UiPrompt {
    /// The method that asked, e.g. `ui.confirm`.
    pub fn method(&self) -> &'static str {
        match self {
            Self::Confirm(_) => "ui.confirm",
            Self::Select(_) => "ui.select",
            Self::Choose(_) => "ui.choose",
            Self::Checklist(_) => "ui.checklist",
            Self::Input(_) => "ui.input",
            Self::Form(_) => "ui.form",
            Self::Secret(_) => "ui.secret",
        }
    }

    /// Whether an answer may hold a typed secret, which only a script run can keep.
    pub fn asks_secret(&self) -> bool {
        match self {
            Self::Secret(_) => true,
            Self::Form(request) => request
                .fields
                .iter()
                .any(|field| field.field_type == FormFieldType::Secret),
            _ => false,
        }
    }

    pub fn title(&self) -> Option<&str> {
        self.frame().title
    }

    pub fn message(&self) -> Option<&str> {
        self.frame().message
    }

    /// The tab whose window should show the dialog; any window when absent.
    pub fn tab(&self) -> Option<TabId> {
        self.frame().tab
    }

    /// How long the script waits for an answer; as long as the run lasts when absent.
    pub fn timeout(&self) -> Option<Duration> {
        self.frame().timeout_ms.map(Duration::from_millis)
    }

    fn frame(&self) -> Frame<'_> {
        macro_rules! frame {
            ($request:expr) => {
                Frame {
                    title: $request.title.as_deref(),
                    message: $request.message.as_deref(),
                    tab: $request.tab,
                    timeout_ms: $request.timeout_ms,
                }
            };
        }
        match self {
            Self::Confirm(request) => frame!(request),
            Self::Select(request) => frame!(request),
            Self::Choose(request) => frame!(request),
            Self::Checklist(request) => frame!(request),
            Self::Input(request) => frame!(request),
            Self::Form(request) => frame!(request),
            Self::Secret(request) => frame!(request),
        }
    }

    /// Checks the whole prompt: lengths, counts, unique values and defaults that are among
    /// what the prompt offers. Fails `InvalidRequest`.
    pub fn validate(&self) -> Result<(), ApiError> {
        let frame = self.frame();
        if let Some(title) = frame.title {
            PlainText::check_len("the title", title, MAX_TITLE)?;
        }
        if let Some(message) = frame.message {
            PlainText::check_len("the message", message, MAX_MESSAGE)?;
        }
        if let Some(timeout) = frame.timeout_ms
            && !(1..=MAX_TIMEOUT_MS).contains(&timeout)
        {
            return Err(ApiError::invalid(format!(
                "timeout_ms must be between 1 and {MAX_TIMEOUT_MS}"
            )));
        }
        match self {
            Self::Confirm(request) => {
                label("yes_label", request.yes_label.as_deref())?;
                label("no_label", request.no_label.as_deref())
            }
            Self::Select(request) => {
                ChoiceOption::validate_list(&request.options)?;
                if request.options.iter().all(|option| is_set(option.disabled)) {
                    return Err(ApiError::invalid("every option is disabled"));
                }
                match &request.default {
                    Some(value) if !pickable(&request.options, value) => Err(ApiError::invalid(
                        format!("the default `{value}` is not one of the enabled options"),
                    )),
                    _ => Ok(()),
                }
            }
            Self::Choose(request) => {
                ChooseButton::validate_list(&request.buttons)?;
                match &request.default {
                    Some(value) if !request.buttons.iter().any(|b| &b.value == value) => {
                        Err(ApiError::invalid(format!(
                            "the default `{value}` is not one of the buttons"
                        )))
                    }
                    _ => Ok(()),
                }
            }
            Self::Checklist(request) => {
                CheckOption::validate_list(&request.options)?;
                let count = request.options.len();
                for (name, bound) in [("min", request.min), ("max", request.max)] {
                    if bound.is_some_and(|bound| bound as usize > count) {
                        return Err(ApiError::invalid(format!(
                            "{name} is above the number of options ({count})"
                        )));
                    }
                }
                if request.max == Some(0) {
                    return Err(ApiError::invalid("max must be at least 1"));
                }
                match (request.min, request.max) {
                    (Some(min), Some(max)) if min > max => {
                        Err(ApiError::invalid("min is above max"))
                    }
                    _ => Ok(()),
                }
            }
            Self::Input(request) => {
                label("label", request.label.as_deref())?;
                label("placeholder", request.placeholder.as_deref())?;
                request.as_field().validate().map_err(input_error)
            }
            Self::Form(request) => {
                label("submit_label", request.submit_label.as_deref())?;
                FormField::validate_form(&request.fields)
            }
            Self::Secret(request) => {
                label("label", request.label.as_deref())?;
                let rules = request.rules();
                if !(1..=MAX_SECRET_BYTES).contains(&rules.max_length) {
                    return Err(ApiError::invalid(format!(
                        "max_length must be 1 to {MAX_SECRET_BYTES}"
                    )));
                }
                if rules.min_length > rules.max_length {
                    return Err(ApiError::invalid("min_length is above max_length"));
                }
                Ok(())
            }
        }
    }

    /// The answer of an unattended run, which never shows a dialog: the prompt's defaults, or
    /// `Unavailable` when there are none. A secret has no default, so `ui.secret` and a form
    /// with a required `secret` field always fail.
    pub fn unattended_answer(&self) -> Result<Value, ApiError> {
        let method = self.method();
        let answer = match self {
            Self::Confirm(request) => request.default.map(UiAnswer::Confirm),
            Self::Select(request) => request.default.clone().map(UiAnswer::Select),
            Self::Choose(request) => request.default.clone().map(UiAnswer::Choose),
            Self::Checklist(request) => {
                let checked: Vec<String> = request
                    .options
                    .iter()
                    .filter(|option| is_set(option.checked))
                    .map(|option| option.value.clone())
                    .collect();
                (!checked.is_empty()).then_some(UiAnswer::Checklist(checked))
            }
            Self::Input(request) => request.default.clone().map(UiAnswer::Input),
            Self::Form(request) => {
                let mut values = BTreeMap::new();
                for field in &request.fields {
                    match &field.default {
                        Some(default) => {
                            values.insert(field.name.clone(), default.clone());
                        }
                        None if is_set(field.required)
                            && field.field_type == FormFieldType::Secret =>
                        {
                            return Err(unattended_secret(&format!(
                                "`{method}` field `{}` is a secret",
                                field.name
                            )));
                        }
                        None if is_set(field.required) => {
                            return Err(unattended(&format!(
                                "`{method}` field `{}` is required and has no default",
                                field.name
                            )));
                        }
                        None => {}
                    }
                }
                Some(UiAnswer::form(values))
            }
            Self::Secret(_) => return Err(unattended_secret(&format!("`{method}` asks for one"))),
        };
        let Some(answer) = answer else {
            return Err(unattended(&format!("`{method}` needs an answer")));
        };
        self.check(answer)
            .map(|checked| checked.result)
            .map_err(|err| {
                unattended(&format!(
                    "the default answer of `{method}` is not valid ({})",
                    err.message
                ))
            })
    }

    /// The script's result for the host's `answer`: `{"confirmed": ..}` for a confirm,
    /// `{"submitted": false}` for any other dismissed prompt, otherwise `{"submitted": true}`
    /// with the value(s). An answer of another kind, or one the prompt does not allow (an
    /// option it does not offer, a value that breaks a field's rules), is `Unavailable`. An
    /// answer holding a typed secret fails too: only [`UiPrompt::answer_keeping`] can keep one.
    pub fn answer(&self, answer: UiAnswer) -> Result<Value, ApiError> {
        self.answer_keeping(answer, &mut |_| {
            Err(ApiError::new(
                ErrorKind::Unavailable,
                "a typed secret needs the run's secret store",
            ))
        })
    }

    /// [`UiPrompt::answer`] that hands every typed secret of a valid answer to `keep` and puts
    /// the handle it returns in the result. `keep` is called only once the whole answer is
    /// valid, and its error is returned as it is.
    pub fn answer_keeping(
        &self,
        answer: UiAnswer,
        keep: &mut SecretKeeper<'_>,
    ) -> Result<Value, ApiError> {
        let checked = self.check(answer).map_err(|err| {
            ApiError::new(
                ErrorKind::Unavailable,
                format!(
                    "the answer to `{}` does not fit the request: {}",
                    self.method(),
                    err.message
                ),
            )
        })?;
        checked.finish(keep)
    }

    /// Whether `answer` fits the prompt, as [`UiPrompt::answer_keeping`] would find; nothing is
    /// kept.
    pub fn accepts(&self, answer: &UiAnswer) -> bool {
        self.check(answer.clone()).is_ok()
    }

    fn check(&self, answer: UiAnswer) -> Result<CheckedAnswer, ApiError> {
        let result = match (self, answer) {
            (Self::Confirm(_), UiAnswer::Confirm(confirmed)) => to_json(Confirmed { confirmed }),
            (Self::Confirm(_), UiAnswer::Dismissed) => to_json(Confirmed { confirmed: false }),
            (_, UiAnswer::Dismissed) => Ok(json!({ "submitted": false })),
            (Self::Select(request), UiAnswer::Select(value)) => {
                if !pickable(&request.options, &value) {
                    return Err(not_offered(&value));
                }
                picked(value)
            }
            (Self::Choose(request), UiAnswer::Choose(value)) => {
                if !request.buttons.iter().any(|button| button.value == value) {
                    return Err(not_offered(&value));
                }
                picked(value)
            }
            (Self::Checklist(request), UiAnswer::Checklist(values)) => to_json(Checked {
                submitted: true,
                values: Some(checklist(request, values)?),
            }),
            (Self::Input(request), UiAnswer::Input(text)) => {
                request
                    .as_field()
                    .check_answer(&FormValue::Text(text.clone()))
                    .map_err(input_error)?;
                picked(text)
            }
            (Self::Form(request), UiAnswer::Form { values, secrets }) => {
                return form(request, values, secrets);
            }
            (Self::Secret(request), UiAnswer::Secret(value)) => {
                request.rules().check(value.expose_secret())?;
                return Ok(CheckedAnswer {
                    result: to_json(SecretAnswer {
                        submitted: true,
                        handle: None,
                    })?,
                    secrets: vec![(SecretSlot::Answer, value)],
                });
            }
            (prompt, answer) => Err(ApiError::invalid(format!(
                "a {} answer to `{}`",
                answer.kind(),
                prompt.method()
            ))),
        };
        result.map(CheckedAnswer::plain)
    }
}

/// The checked values in option order, after checking each is offered once, disabled options
/// kept as they started and the count within `min..=max`.
fn checklist(request: &ChecklistRequest, values: Vec<String>) -> Result<Vec<String>, ApiError> {
    let mut chosen = HashSet::new();
    for value in &values {
        if !request.options.iter().any(|option| &option.value == value) {
            return Err(not_offered(value));
        }
        if !chosen.insert(value.as_str()) {
            return Err(ApiError::invalid(format!("`{value}` is checked twice")));
        }
    }
    if let Some(option) = request.options.iter().find(|option| {
        is_set(option.disabled) && is_set(option.checked) != chosen.contains(option.value())
    }) {
        return Err(ApiError::invalid(format!(
            "the disabled option `{}` changed",
            option.value
        )));
    }
    let count = chosen.len();
    if request.min.is_some_and(|min| count < min as usize) {
        return Err(ApiError::invalid(format!(
            "{count} checked, at least {} needed",
            request.min.unwrap_or_default()
        )));
    }
    if request.max.is_some_and(|max| count > max as usize) {
        return Err(ApiError::invalid(format!(
            "{count} checked, at most {} allowed",
            request.max.unwrap_or_default()
        )));
    }
    Ok(request
        .options
        .iter()
        .filter(|option| chosen.contains(option.value()))
        .map(|option| option.value.clone())
        .collect())
}

/// Each value checked against its field and returned in the field's type; every required
/// field must have one. A `secret` field takes only a typed secret, never a plain value, and an
/// empty one counts as no value.
fn form(
    request: &FormRequest,
    values: BTreeMap<String, FormValue>,
    mut secrets: BTreeMap<String, SecretValue>,
) -> Result<CheckedAnswer, ApiError> {
    let field_named = |name: &str| request.fields.iter().find(|field| field.name == name);
    if let Some(name) = values.keys().find(|name| field_named(name).is_none()) {
        return Err(ApiError::invalid(format!("no field `{name}`")));
    }
    if let Some(name) = secrets.keys().find(|name| {
        field_named(name).is_none_or(|field| field.field_type != FormFieldType::Secret)
    }) {
        return Err(ApiError::invalid(format!("no secret field `{name}`")));
    }
    let mut checked = BTreeMap::new();
    let mut typed = Vec::new();
    for field in &request.fields {
        let name = &field.name;
        if field.field_type == FormFieldType::Secret {
            if values.contains_key(name) {
                return Err(ApiError::invalid(format!(
                    "`{name}`: a secret field is answered with a typed secret only"
                )));
            }
            match secrets.remove(name) {
                Some(value) => {
                    field
                        .secret_rules()
                        .check(value.expose_secret())
                        .map_err(|err| ApiError::invalid(format!("`{name}`: {}", err.message)))?;
                    if !value.expose_secret().is_empty() {
                        typed.push((SecretSlot::Field(name.clone()), value));
                    }
                }
                None if is_set(field.required) => {
                    return Err(ApiError::invalid(format!("`{name}`: a value is required")));
                }
                None => {}
            }
            continue;
        }
        match values.get(name) {
            Some(value) => {
                checked.insert(name.clone(), field.check_answer(value)?);
            }
            None if is_set(field.required) => {
                return Err(ApiError::invalid(format!("`{name}`: a value is required")));
            }
            None => {}
        }
    }
    Ok(CheckedAnswer {
        result: to_json(FormAnswer {
            submitted: true,
            values: Some(checked),
        })?,
        secrets: typed,
    })
}

fn pickable(options: &[ChoiceOption], value: &str) -> bool {
    options
        .iter()
        .any(|option| option.value == value && !is_set(option.disabled))
}

fn is_set(flag: Option<bool>) -> bool {
    flag == Some(true)
}

fn label(what: &str, text: Option<&str>) -> Result<(), ApiError> {
    text.map_or(Ok(()), |text| PlainText::check_len(what, text, MAX_LABEL))
}

fn picked(value: String) -> Result<Value, ApiError> {
    to_json(Picked {
        submitted: true,
        value: Some(value),
    })
}

fn not_offered(value: &str) -> ApiError {
    ApiError::invalid(format!("`{value}` is not one of the choices offered"))
}

/// Drops the internal field name [`InputRequest::as_field`] puts in its messages.
fn input_error(err: ApiError) -> ApiError {
    ApiError::new(err.kind, err.message.replace("`value`: ", ""))
}

fn unattended(detail: &str) -> ApiError {
    ApiError::new(
        ErrorKind::Unavailable,
        format!(
            "this run is unattended (scheduler or --non-interactive): {detail}; pass a default \
             or run it from the Scripts panel"
        ),
    )
}

fn unattended_secret(detail: &str) -> ApiError {
    ApiError::new(
        ErrorKind::Unavailable,
        format!(
            "this run is unattended (scheduler or --non-interactive): {detail}, which only a \
             person can type; run it from the Scripts panel or a terminal"
        ),
    )
}

fn to_json(value: impl Serialize) -> Result<Value, ApiError> {
    serde_json::to_value(value)
        .map_err(|err| ApiError::invalid(format!("the answer could not be encoded: {err}")))
}

#[cfg(test)]
mod tests;
