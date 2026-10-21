//! What a `ui.*` request asks the host and what the host answers. [`super::Api`] validates a
//! prompt before the host sees it, answers it itself in an unattended run, and checks the
//! host's answer against the prompt before the script gets it, so a script only ever receives
//! a value it offered or one that passes its own rules.

use std::collections::{BTreeMap, HashSet};
use std::time::Duration;

use serde::Serialize;
use serde_json::{Value, json};

use super::error::{ApiError, ErrorKind};
use super::model::TabId;
use super::request::{
    Checked, ChecklistRequest, ChooseRequest, ConfirmRequest, Confirmed, FormAnswer, FormRequest,
    InputRequest, Picked, SelectRequest,
};
use super::ui::{
    CheckOption, ChoiceOption, ChooseButton, FormField, FormValue, MAX_LABEL, MAX_MESSAGE,
    MAX_TIMEOUT_MS, MAX_TITLE, PlainText, UiOption,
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
}

/// The host's answer to a [`UiPrompt`], of the prompt's own kind, or [`UiAnswer::Dismissed`]
/// when the user closed the dialog without answering (No for a confirm).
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
    /// One value per field that has one, by field name.
    Form(BTreeMap<String, FormValue>),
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
        }
    }

    /// The answer of an unattended run, which never shows a dialog: the prompt's defaults, or
    /// `Unavailable` when there are none.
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
                        None if is_set(field.required) => {
                            return Err(unattended(&format!(
                                "`{method}` field `{}` is required and has no default",
                                field.name
                            )));
                        }
                        None => {}
                    }
                }
                Some(UiAnswer::Form(values))
            }
        };
        let Some(answer) = answer else {
            return Err(unattended(&format!("`{method}` needs an answer")));
        };
        self.check(answer).map_err(|err| {
            unattended(&format!(
                "the default answer of `{method}` is not valid ({})",
                err.message
            ))
        })
    }

    /// The script's result for the host's `answer`: `{"confirmed": ..}` for a confirm,
    /// `{"submitted": false}` for any other dismissed prompt, otherwise `{"submitted": true}`
    /// with the value(s). An answer of another kind, or one the prompt does not allow (an
    /// option it does not offer, a value that breaks a field's rules), is `Unavailable`.
    pub fn answer(&self, answer: UiAnswer) -> Result<Value, ApiError> {
        self.check(answer).map_err(|err| {
            ApiError::new(
                ErrorKind::Unavailable,
                format!(
                    "the answer to `{}` does not fit the request: {}",
                    self.method(),
                    err.message
                ),
            )
        })
    }

    fn check(&self, answer: UiAnswer) -> Result<Value, ApiError> {
        match (self, answer) {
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
            (Self::Form(request), UiAnswer::Form(values)) => to_json(FormAnswer {
                submitted: true,
                values: Some(form(request, values)?),
            }),
            (prompt, answer) => Err(ApiError::invalid(format!(
                "a {} answer to `{}`",
                answer.kind(),
                prompt.method()
            ))),
        }
    }
}

impl UiAnswer {
    fn kind(&self) -> &'static str {
        match self {
            Self::Dismissed => "dismissed",
            Self::Confirm(_) => "confirm",
            Self::Select(_) => "select",
            Self::Choose(_) => "choose",
            Self::Checklist(_) => "checklist",
            Self::Input(_) => "input",
            Self::Form(_) => "form",
        }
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
/// field must have one.
fn form(
    request: &FormRequest,
    values: BTreeMap<String, FormValue>,
) -> Result<BTreeMap<String, FormValue>, ApiError> {
    if let Some(name) = values
        .keys()
        .find(|name| !request.fields.iter().any(|field| &field.name == *name))
    {
        return Err(ApiError::invalid(format!("no field `{name}`")));
    }
    let mut checked = BTreeMap::new();
    for field in &request.fields {
        match values.get(&field.name) {
            Some(value) => {
                checked.insert(field.name.clone(), field.check_answer(value)?);
            }
            None if is_set(field.required) => {
                return Err(ApiError::invalid(format!(
                    "`{}`: a value is required",
                    field.name
                )));
            }
            None => {}
        }
    }
    Ok(checked)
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

fn to_json(value: impl Serialize) -> Result<Value, ApiError> {
    serde_json::to_value(value)
        .map_err(|err| ApiError::invalid(format!("the answer could not be encoded: {err}")))
}

#[cfg(test)]
mod tests;
