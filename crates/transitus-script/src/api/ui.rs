//! The prompt and form model shared by the script UI API, parameter declarations, dialogs and
//! secret handles. Everything here is pure: types, limits and validation, no rendering and no
//! randomness. Text is plain: the host never interprets markup, and [`PlainText::clean`] strips
//! what could spoof a dialog.

use std::borrow::Cow;
use std::collections::HashSet;
use std::fmt;
use std::sync::Arc;

use regex::RegexBuilder;
use schemars::{JsonSchema, Schema, SchemaGenerator, json_schema};
use serde::{Deserialize, Deserializer, Serialize, Serializer};
use transitus_core::logging::Secret;

use super::error::ApiError;
use super::request::REGEX_SIZE_LIMIT;

/// The longest dialog title, in characters.
pub const MAX_TITLE: usize = 120;
/// The longest dialog message, in characters.
pub const MAX_MESSAGE: usize = 4000;
/// The most options in one selection.
pub const MAX_OPTIONS: usize = 200;
/// The most fields in one form.
pub const MAX_FORM_FIELDS: usize = 32;
/// The longest label, option value or description, in characters.
pub const MAX_LABEL: usize = 200;
/// The most bytes one answer may hold.
pub const MAX_ANSWER_BYTES: usize = 4096;
/// The fewest buttons in a choose dialog.
pub const MIN_BUTTONS: usize = 2;
/// The most buttons in a choose dialog.
pub const MAX_BUTTONS: usize = 6;
/// The longest prompt timeout (one day).
pub const MAX_TIMEOUT_MS: u64 = 86_400_000;
/// The most bytes one typed secret may hold.
pub const MAX_SECRET_BYTES: usize = 1024;
/// The longest typed secret, in characters, when the request sets no `max_length`.
pub const DEFAULT_SECRET_LENGTH: usize = 256;

const MAX_FIELD_NAME: usize = 64;

/// Plain text rules for everything shown in a dialog.
pub struct PlainText;

impl PlainText {
    /// Strips C0 and C1 control characters and bidi controls; keeps `\n` and `\t` only when
    /// `multiline`.
    pub fn clean(text: &str, multiline: bool) -> String {
        text.chars()
            .filter(|&c| match c {
                '\n' | '\t' => multiline,
                c => !c.is_control() && !Self::is_bidi_control(c),
            })
            .collect()
    }

    /// Refuses `text` longer than `max` characters; `what` names it in the message.
    pub fn check_len(what: &str, text: &str, max: usize) -> Result<(), ApiError> {
        if text.chars().count() > max {
            return Err(ApiError::invalid(format!(
                "{what} is longer than {max} characters"
            )));
        }
        Ok(())
    }

    fn is_bidi_control(c: char) -> bool {
        matches!(
            c,
            '\u{061C}' | '\u{200E}' | '\u{200F}' | '\u{202A}'..='\u{202E}' | '\u{2066}'..='\u{2069}'
        )
    }
}

/// An entry of a list that is validated as a whole: counted, checked one by one and unique by
/// value.
pub trait UiOption: Sized {
    const MIN_COUNT: usize = 1;
    const MAX_COUNT: usize = MAX_OPTIONS;

    fn value(&self) -> &str;

    fn validate(&self) -> Result<(), ApiError>;

    fn validate_list(items: &[Self]) -> Result<(), ApiError> {
        if !(Self::MIN_COUNT..=Self::MAX_COUNT).contains(&items.len()) {
            return Err(ApiError::invalid(format!(
                "expected {} to {} entries, got {}",
                Self::MIN_COUNT,
                Self::MAX_COUNT,
                items.len()
            )));
        }
        let mut seen = HashSet::new();
        for item in items {
            item.validate()?;
            if !seen.insert(item.value()) {
                return Err(ApiError::invalid(format!(
                    "the value `{}` appears twice",
                    item.value()
                )));
            }
        }
        Ok(())
    }
}

fn check_value_text(value: &str) -> Result<(), ApiError> {
    if value.is_empty() {
        return Err(ApiError::invalid("an option value is empty"));
    }
    PlainText::check_len("an option value", value, MAX_LABEL)
}

fn check_optional_text(what: &str, text: Option<&str>) -> Result<(), ApiError> {
    text.map_or(Ok(()), |text| PlainText::check_len(what, text, MAX_LABEL))
}

/// One entry of a single-selection list.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct ChoiceOption {
    /// What the script receives when this entry is picked.
    pub value: String,
    /// What the dialog shows; the value when absent.
    #[serde(default)]
    pub label: Option<String>,
    #[serde(default)]
    pub description: Option<String>,
    /// Shown but not pickable.
    #[serde(default)]
    pub disabled: Option<bool>,
}

impl UiOption for ChoiceOption {
    fn value(&self) -> &str {
        &self.value
    }

    fn validate(&self) -> Result<(), ApiError> {
        check_value_text(&self.value)?;
        check_optional_text("an option label", self.label.as_deref())?;
        check_optional_text("an option description", self.description.as_deref())
    }
}

/// One entry of a check/uncheck list.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct CheckOption {
    /// What the script receives when this entry is checked.
    pub value: String,
    /// What the dialog shows; the value when absent.
    #[serde(default)]
    pub label: Option<String>,
    #[serde(default)]
    pub description: Option<String>,
    #[serde(default)]
    pub disabled: Option<bool>,
    /// Starts checked.
    #[serde(default)]
    pub checked: Option<bool>,
}

impl UiOption for CheckOption {
    fn value(&self) -> &str {
        &self.value
    }

    fn validate(&self) -> Result<(), ApiError> {
        check_value_text(&self.value)?;
        check_optional_text("an option label", self.label.as_deref())?;
        check_optional_text("an option description", self.description.as_deref())
    }
}

/// One button of a choose dialog.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct ChooseButton {
    /// What the script receives when this button is pressed.
    pub value: String,
    /// What the button shows; the value when absent.
    #[serde(default)]
    pub label: Option<String>,
    /// Styled as a destructive action.
    #[serde(default)]
    pub danger: Option<bool>,
}

impl UiOption for ChooseButton {
    const MIN_COUNT: usize = MIN_BUTTONS;
    const MAX_COUNT: usize = MAX_BUTTONS;

    fn value(&self) -> &str {
        &self.value
    }

    fn validate(&self) -> Result<(), ApiError> {
        check_value_text(&self.value)?;
        check_optional_text("a button label", self.label.as_deref())
    }
}

/// One entry of a `choice` or `multichoice` form field.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct FormChoice {
    pub value: String,
    /// What the form shows; the value when absent.
    #[serde(default)]
    pub label: Option<String>,
}

impl UiOption for FormChoice {
    fn value(&self) -> &str {
        &self.value
    }

    fn validate(&self) -> Result<(), ApiError> {
        check_value_text(&self.value)?;
        check_optional_text("a choice label", self.label.as_deref())
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum FormFieldType {
    String,
    Integer,
    Number,
    Boolean,
    Choice,
    Multichoice,
    // Typed into a masked field; the answer is a secret handle, never the text (a plain comment,
    // so the schema keeps one enum of every type).
    Secret,
}

impl FormFieldType {
    fn name(self) -> &'static str {
        match self {
            Self::String => "string",
            Self::Integer => "integer",
            Self::Number => "number",
            Self::Boolean => "boolean",
            Self::Choice => "choice",
            Self::Multichoice => "multichoice",
            Self::Secret => "secret",
        }
    }

    fn is_numeric(self) -> bool {
        matches!(self, Self::Integer | Self::Number)
    }

    fn has_choices(self) -> bool {
        matches!(self, Self::Choice | Self::Multichoice)
    }
}

/// A form value, as a default or an answer. The variant order is the order JSON is tried in, so
/// `3` is an integer and `3.5` a number.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize, JsonSchema)]
#[serde(untagged)]
pub enum FormValue {
    Bool(bool),
    Integer(i64),
    Number(f64),
    Text(String),
    List(Vec<String>),
}

impl FormValue {
    /// The value as one command-line argument: `true`/`false`, decimal digits, the number as
    /// `f64` prints it, text as is, a list joined with `,`.
    pub fn to_arg(&self) -> String {
        match self {
            Self::Bool(value) => value.to_string(),
            Self::Integer(value) => value.to_string(),
            Self::Number(value) => value.to_string(),
            Self::Text(value) => value.clone(),
            Self::List(values) => values.join(","),
        }
    }

    fn kind(&self) -> &'static str {
        match self {
            Self::Bool(_) => "a boolean",
            Self::Integer(_) => "an integer",
            Self::Number(_) => "a number",
            Self::Text(_) => "text",
            Self::List(_) => "a list",
        }
    }
}

/// One field of a form or one declared script parameter.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct FormField {
    /// `[A-Za-z_][A-Za-z0-9_-]{0,63}`; the key of the answer.
    pub name: String,
    #[serde(rename = "type")]
    pub field_type: FormFieldType,
    /// What the form shows; the name when absent.
    #[serde(default)]
    pub label: Option<String>,
    #[serde(default)]
    pub description: Option<String>,
    /// Must have the field's type and satisfy its other rules; not allowed on `secret`.
    #[serde(default)]
    pub default: Option<FormValue>,
    /// An empty answer is refused; not allowed on `boolean`.
    #[serde(default)]
    pub required: Option<bool>,
    /// The entries of a `choice` or `multichoice` field; refused on other types.
    #[serde(default)]
    pub choices: Option<Vec<FormChoice>>,
    /// Lower bound of an `integer` or `number` field.
    #[serde(default)]
    pub min: Option<f64>,
    /// Upper bound of an `integer` or `number` field.
    #[serde(default)]
    pub max: Option<f64>,
    /// A regex a non-empty `string` answer must match somewhere (anchor it with `^` and `$`).
    #[serde(default)]
    pub pattern: Option<String>,
    /// Longest `string` answer (1 to 4096) or `secret` answer (1 to 1024, default 256), in
    /// characters.
    #[serde(default)]
    pub max_length: Option<usize>,
    /// A `string` field takes several lines.
    #[serde(default)]
    pub multiline: Option<bool>,
}

impl FormField {
    /// Checks the whole form: 1 to [`MAX_FORM_FIELDS`] valid fields with unique names.
    pub fn validate_form(fields: &[Self]) -> Result<(), ApiError> {
        if !(1..=MAX_FORM_FIELDS).contains(&fields.len()) {
            return Err(ApiError::invalid(format!(
                "a form needs 1 to {MAX_FORM_FIELDS} fields, got {}",
                fields.len()
            )));
        }
        let mut seen = HashSet::new();
        for field in fields {
            field.validate()?;
            if !seen.insert(field.name.as_str()) {
                return Err(ApiError::invalid(format!(
                    "the field name `{}` appears twice",
                    field.name
                )));
            }
        }
        Ok(())
    }

    pub fn validate(&self) -> Result<(), ApiError> {
        self.validate_name()?;
        let name = &self.name;
        let kind = self.field_type;
        check_optional_text("a field label", self.label.as_deref())?;
        check_optional_text("a field description", self.description.as_deref())?;
        self.validate_choices()?;
        if (self.min.is_some() || self.max.is_some()) && !kind.is_numeric() {
            return Err(ApiError::invalid(format!(
                "`{name}`: min and max only apply to integer and number fields"
            )));
        }
        for bound in [self.min, self.max].into_iter().flatten() {
            if !bound.is_finite() {
                return Err(ApiError::invalid(format!(
                    "`{name}`: a bound must be a finite number"
                )));
            }
        }
        if let (Some(min), Some(max)) = (self.min, self.max)
            && min > max
        {
            return Err(ApiError::invalid(format!("`{name}`: min is above max")));
        }
        if kind != FormFieldType::String && (self.pattern.is_some() || self.multiline.is_some()) {
            return Err(ApiError::invalid(format!(
                "`{name}`: pattern and multiline only apply to string fields"
            )));
        }
        let longest = match kind {
            FormFieldType::String => MAX_ANSWER_BYTES,
            FormFieldType::Secret => MAX_SECRET_BYTES,
            _ if self.max_length.is_some() => {
                return Err(ApiError::invalid(format!(
                    "`{name}`: max_length only applies to string and secret fields"
                )));
            }
            _ => 0,
        };
        if let Some(max_length) = self.max_length
            && !(1..=longest).contains(&max_length)
        {
            return Err(ApiError::invalid(format!(
                "`{name}`: max_length must be 1 to {longest}"
            )));
        }
        if kind == FormFieldType::Secret && self.default.is_some() {
            return Err(ApiError::invalid(format!(
                "`{name}`: a secret field has no default"
            )));
        }
        if self.pattern.is_some() {
            self.compiled_pattern()?;
        }
        if kind == FormFieldType::Boolean && self.required.is_some() {
            return Err(ApiError::invalid(format!(
                "`{name}`: a boolean field cannot be required"
            )));
        }
        if let Some(default) = &self.default {
            self.coerce(default)
                .map_err(|err| ApiError::invalid(format!("invalid default: {}", err.message)))?;
        }
        Ok(())
    }

    /// Checks `answer` against the field and returns it in the field's own type (an integer
    /// answer to a `number` field becomes a number).
    pub fn check_answer(&self, answer: &FormValue) -> Result<FormValue, ApiError> {
        let value = self.coerce(answer)?;
        if self.required == Some(true) && Self::is_empty(&value) {
            return Err(self.answer_error("a value is required"));
        }
        Ok(value)
    }

    fn validate_name(&self) -> Result<(), ApiError> {
        let mut chars = self.name.chars();
        let valid = chars
            .next()
            .is_some_and(|c| c.is_ascii_alphabetic() || c == '_')
            && self.name.len() <= MAX_FIELD_NAME
            && chars.all(|c| c.is_ascii_alphanumeric() || c == '_' || c == '-');
        if valid {
            Ok(())
        } else {
            Err(ApiError::invalid(format!(
                "the field name must match [A-Za-z_][A-Za-z0-9_-]{{0,{}}}",
                MAX_FIELD_NAME - 1
            )))
        }
    }

    fn validate_choices(&self) -> Result<(), ApiError> {
        let name = &self.name;
        match (&self.choices, self.field_type.has_choices()) {
            (None, false) => Ok(()),
            (Some(_), false) => Err(ApiError::invalid(format!(
                "`{name}`: choices only apply to choice and multichoice fields"
            ))),
            (None, true) => Err(ApiError::invalid(format!(
                "`{name}`: a {} field needs choices",
                self.field_type.name()
            ))),
            (Some(choices), true) => {
                FormChoice::validate_list(choices)
                    .map_err(|err| ApiError::invalid(format!("`{name}`: {}", err.message)))?;
                match choices.iter().find(|choice| choice.value.contains(',')) {
                    Some(choice) => Err(ApiError::invalid(format!(
                        "`{name}`: the choice `{}` contains a comma",
                        choice.value
                    ))),
                    None => Ok(()),
                }
            }
        }
    }

    fn compiled_pattern(&self) -> Result<Option<regex::Regex>, ApiError> {
        self.pattern
            .as_deref()
            .map(|pattern| {
                RegexBuilder::new(pattern)
                    .size_limit(REGEX_SIZE_LIMIT)
                    .build()
                    .map_err(|err| {
                        ApiError::invalid(format!("`{}`: invalid pattern: {err}", self.name))
                    })
            })
            .transpose()
    }

    /// What a value typed into this `secret` field must be.
    pub fn secret_rules(&self) -> SecretRules {
        SecretRules {
            min_length: usize::from(self.required == Some(true)),
            max_length: self.max_length.unwrap_or(DEFAULT_SECRET_LENGTH),
        }
    }

    fn answer_error(&self, message: &str) -> ApiError {
        ApiError::invalid(format!("`{}`: {message}", self.name))
    }

    fn is_empty(value: &FormValue) -> bool {
        match value {
            FormValue::Text(text) => text.is_empty(),
            FormValue::List(items) => items.is_empty(),
            _ => false,
        }
    }

    /// Type, range, choices, length and pattern; everything except `required`.
    fn coerce(&self, value: &FormValue) -> Result<FormValue, ApiError> {
        let coerced = match (self.field_type, value) {
            (FormFieldType::Boolean, FormValue::Bool(_)) => value.clone(),
            (FormFieldType::Integer, FormValue::Integer(number)) => {
                self.check_range(*number as f64)?;
                value.clone()
            }
            (FormFieldType::Integer, FormValue::Number(number)) => {
                // 2^53: the largest range where every whole f64 is an exact i64.
                if number.fract() != 0.0 || number.abs() > 9_007_199_254_740_992.0 {
                    return Err(self.answer_error("expected a whole number"));
                }
                self.check_range(*number)?;
                FormValue::Integer(*number as i64)
            }
            (FormFieldType::Number, FormValue::Integer(number)) => {
                let number = *number as f64;
                self.check_range(number)?;
                FormValue::Number(number)
            }
            (FormFieldType::Number, FormValue::Number(number)) => {
                if !number.is_finite() {
                    return Err(self.answer_error("the number must be finite"));
                }
                self.check_range(*number)?;
                value.clone()
            }
            (FormFieldType::String, FormValue::Text(text)) => {
                self.check_text(text)?;
                value.clone()
            }
            (FormFieldType::Choice, FormValue::Text(text)) => {
                self.check_in_choices(text)?;
                value.clone()
            }
            // A secret reaches a script, and its parameters, only as a handle.
            (FormFieldType::Secret, FormValue::Text(text)) => {
                if SecretHandle::parse(text).is_err() {
                    return Err(self.answer_error("expected a secret handle"));
                }
                value.clone()
            }
            (FormFieldType::Multichoice, FormValue::List(items)) => {
                let mut seen = HashSet::new();
                for item in items {
                    self.check_in_choices(item)?;
                    if !seen.insert(item) {
                        return Err(self.answer_error(&format!("`{item}` is chosen twice")));
                    }
                }
                value.clone()
            }
            (kind, other) => {
                return Err(self.answer_error(&format!(
                    "expected a {} value, got {}",
                    kind.name(),
                    other.kind()
                )));
            }
        };
        if coerced.to_arg().len() > MAX_ANSWER_BYTES {
            return Err(self.answer_error(&format!("longer than {MAX_ANSWER_BYTES} bytes")));
        }
        Ok(coerced)
    }

    fn check_range(&self, number: f64) -> Result<(), ApiError> {
        if self.min.is_some_and(|min| number < min) || self.max.is_some_and(|max| number > max) {
            return Err(self.answer_error(&format!("{number} is out of range")));
        }
        Ok(())
    }

    fn check_in_choices(&self, value: &str) -> Result<(), ApiError> {
        let known = self
            .choices
            .as_deref()
            .unwrap_or_default()
            .iter()
            .any(|choice| choice.value == value);
        if known {
            Ok(())
        } else {
            Err(self.answer_error(&format!("`{value}` is not one of the choices")))
        }
    }

    fn check_text(&self, text: &str) -> Result<(), ApiError> {
        if self
            .max_length
            .is_some_and(|max| text.chars().count() > max)
        {
            return Err(self.answer_error("the text is too long"));
        }
        if !text.is_empty()
            && let Some(pattern) = self.compiled_pattern()?
            && !pattern.is_match(text)
        {
            return Err(self.answer_error("the text does not match the pattern"));
        }
        Ok(())
    }
}

/// What a typed secret must be: a length range in characters, at most [`MAX_SECRET_BYTES`]
/// bytes and no control characters (they would act on the terminal it is typed into).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SecretRules {
    pub min_length: usize,
    pub max_length: usize,
}

impl SecretRules {
    /// Checks `typed`; a message never repeats it.
    pub fn check(&self, typed: &str) -> Result<(), ApiError> {
        let chars = typed.chars().count();
        if chars < self.min_length {
            return Err(ApiError::invalid(if self.min_length == 1 {
                "a value is required".to_owned()
            } else {
                format!("at least {} characters are needed", self.min_length)
            }));
        }
        if chars > self.max_length || typed.len() > MAX_SECRET_BYTES {
            return Err(ApiError::invalid("the secret is too long"));
        }
        if typed.chars().any(char::is_control) {
            return Err(ApiError::invalid("the secret contains control characters"));
        }
        Ok(())
    }
}

/// A secret the user typed into a dialog, on its way to the run's secret store and from there
/// to the command that types it. Clones share one copy, wiped when the last is dropped; `Debug`
/// never shows it and it cannot be serialized.
#[derive(Clone)]
pub struct SecretValue(Arc<Secret<String>>);

impl SecretValue {
    pub fn new(secret: Secret<String>) -> Self {
        Self(Arc::new(secret))
    }

    /// The typed text, for the host that types it into a command and nothing else.
    pub fn expose_secret(&self) -> &str {
        self.0.expose_secret()
    }

    /// Watches the shared copy, so a test can tell it was dropped (and so wiped).
    #[cfg(test)]
    pub(crate) fn watch(&self) -> std::sync::Weak<Secret<String>> {
        Arc::downgrade(&self.0)
    }
}

impl fmt::Debug for SecretValue {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("SecretValue(<secret>)")
    }
}

impl PartialEq for SecretValue {
    fn eq(&self, other: &Self) -> bool {
        self.expose_secret() == other.expose_secret()
    }
}

impl Eq for SecretValue {}

const SECRET_PREFIX: &str = "sec_";
const SECRET_HEX_LEN: usize = 32;

/// What stands in for a secret in text a run reports.
pub const MASKED: &str = "<secret>";

/// An opaque reference to a secret the host holds. The wire form is a string a script can hold
/// and pass back but never read the secret from; nothing here prints or converts it by accident.
#[derive(Clone, PartialEq, Eq, Hash)]
pub struct SecretHandle(String);

impl SecretHandle {
    /// Accepts `sec_` and 32 lowercase hex digits. The error never repeats the input.
    pub fn parse(text: &str) -> Result<Self, ApiError> {
        let valid = text.strip_prefix(SECRET_PREFIX).is_some_and(|hex| {
            hex.len() == SECRET_HEX_LEN
                && hex.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
        });
        if valid {
            Ok(Self(text.to_owned()))
        } else {
            Err(ApiError::invalid(
                "not a secret handle (expected `sec_` and 32 lowercase hex digits)",
            ))
        }
    }

    /// Builds a handle from 16 random bytes the caller supplies.
    pub fn from_bytes(bytes: [u8; 16]) -> Self {
        let mut id = String::with_capacity(SECRET_PREFIX.len() + SECRET_HEX_LEN);
        id.push_str(SECRET_PREFIX);
        for byte in bytes {
            id.push_str(&format!("{byte:02x}"));
        }
        Self(id)
    }

    /// The wire form.
    pub fn expose_id(&self) -> &str {
        &self.0
    }

    /// Whether `text` holds something shaped like a handle anywhere.
    pub fn occurs_in(text: &str) -> bool {
        text.match_indices(SECRET_PREFIX)
            .any(|(at, _)| Self::is_handle_at(text, at))
    }

    /// `text` with everything shaped like a handle replaced by [`MASKED`].
    pub fn mask_in(text: &str) -> String {
        let mut masked = String::with_capacity(text.len());
        let mut copied = 0;
        for (at, _) in text.match_indices(SECRET_PREFIX) {
            if Self::is_handle_at(text, at) {
                masked.push_str(&text[copied..at]);
                masked.push_str(MASKED);
                copied = at + SECRET_PREFIX.len() + SECRET_HEX_LEN;
            }
        }
        masked.push_str(&text[copied..]);
        masked
    }

    /// Whether the prefix found at byte `at` of `text` is followed by a handle's hex digits.
    fn is_handle_at(text: &str, at: usize) -> bool {
        text.as_bytes()[at + SECRET_PREFIX.len()..]
            .get(..SECRET_HEX_LEN)
            .is_some_and(|hex| hex.iter().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f')))
    }
}

impl fmt::Debug for SecretHandle {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("SecretHandle(<secret>)")
    }
}

impl fmt::Display for SecretHandle {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("<secret>")
    }
}

impl Serialize for SecretHandle {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.serialize_str(&self.0)
    }
}

impl<'de> Deserialize<'de> for SecretHandle {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let text = String::deserialize(deserializer)?;
        Self::parse(&text).map_err(serde::de::Error::custom)
    }
}

impl JsonSchema for SecretHandle {
    fn schema_name() -> Cow<'static, str> {
        "SecretHandle".into()
    }

    fn json_schema(_: &mut SchemaGenerator) -> Schema {
        json_schema!({
            "description": "Opaque reference to a secret held by the host.",
            "type": "string",
            "pattern": "^sec_[0-9a-f]{32}$"
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn field(name: &str, field_type: FormFieldType) -> FormField {
        FormField {
            name: name.into(),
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
                    value: (*value).into(),
                    label: None,
                })
                .collect(),
        )
    }

    fn text(value: &str) -> FormValue {
        FormValue::Text(value.into())
    }

    fn option(value: &str) -> ChoiceOption {
        ChoiceOption {
            value: value.into(),
            label: None,
            description: None,
            disabled: None,
        }
    }

    fn button(value: &str) -> ChooseButton {
        ChooseButton {
            value: value.into(),
            label: None,
            danger: None,
        }
    }

    #[test]
    fn field_name_rule() {
        let long = "a".repeat(65);
        for bad in ["1a", "a b", "", "-a", long.as_str()] {
            assert!(
                field(bad, FormFieldType::String).validate().is_err(),
                "{bad}"
            );
        }
        let longest = "a".repeat(64);
        for good in ["_x", "a-b", "A9", longest.as_str()] {
            assert!(
                field(good, FormFieldType::String).validate().is_ok(),
                "{good}"
            );
        }
    }

    #[test]
    fn choices_are_required_only_for_choice_fields() {
        assert!(field("a", FormFieldType::Choice).validate().is_err());
        assert!(field("a", FormFieldType::Multichoice).validate().is_err());
        let mut string = field("a", FormFieldType::String);
        string.choices = choices(&["x"]);
        assert!(string.validate().is_err());
        let mut choice = field("a", FormFieldType::Choice);
        choice.choices = choices(&["x"]);
        assert!(choice.validate().is_ok());
        choice.choices = Some(Vec::new());
        assert!(choice.validate().is_err());
    }

    #[test]
    fn choice_values_are_unique_and_comma_free() {
        let mut multi = field("a", FormFieldType::Multichoice);
        multi.choices = choices(&["x", "y,z"]);
        assert!(multi.validate().unwrap_err().message.contains("comma"));
        multi.choices = choices(&["x", "x"]);
        assert!(multi.validate().is_err());
    }

    #[test]
    fn bounds_and_string_rules_apply_to_their_types_only() {
        let mut string = field("a", FormFieldType::String);
        string.min = Some(1.0);
        assert!(string.validate().is_err());
        let mut integer = field("a", FormFieldType::Integer);
        integer.pattern = Some("x".into());
        assert!(integer.validate().is_err());
        integer.pattern = None;
        integer.max_length = Some(3);
        assert!(integer.validate().is_err());
        integer.max_length = None;
        integer.multiline = Some(true);
        assert!(integer.validate().is_err());
        integer.multiline = None;
        integer.min = Some(5.0);
        integer.max = Some(4.0);
        assert!(integer.validate().unwrap_err().message.contains("min"));
        integer.max = Some(5.0);
        assert!(integer.validate().is_ok());
        integer.max = Some(f64::INFINITY);
        assert!(integer.validate().is_err());
    }

    #[test]
    fn string_limits_and_pattern_are_validated() {
        let mut string = field("a", FormFieldType::String);
        string.pattern = Some("(".into());
        assert!(string.validate().is_err());
        string.pattern = Some("^[a-z]+$".into());
        assert!(string.validate().is_ok());
        string.max_length = Some(0);
        assert!(string.validate().is_err());
        string.max_length = Some(MAX_ANSWER_BYTES + 1);
        assert!(string.validate().is_err());
    }

    #[test]
    fn boolean_cannot_be_required() {
        let mut boolean = field("a", FormFieldType::Boolean);
        assert!(boolean.validate().is_ok());
        boolean.required = Some(false);
        assert!(boolean.validate().is_err());
    }

    #[test]
    fn defaults_are_checked_against_the_field() {
        let mut choice = field("a", FormFieldType::Choice);
        choice.choices = choices(&["x", "y"]);
        choice.default = Some(text("z"));
        assert!(choice.validate().unwrap_err().message.contains("default"));
        choice.default = Some(text("y"));
        assert!(choice.validate().is_ok());
        choice.default = Some(FormValue::Bool(true));
        assert!(choice.validate().is_err());

        let mut multi = field("a", FormFieldType::Multichoice);
        multi.choices = choices(&["x", "y"]);
        multi.default = Some(FormValue::List(vec!["x".into(), "q".into()]));
        assert!(multi.validate().is_err());
        multi.default = Some(FormValue::List(vec!["x".into()]));
        assert!(multi.validate().is_ok());

        let mut integer = field("a", FormFieldType::Integer);
        integer.min = Some(1.0);
        integer.max = Some(3.0);
        integer.default = Some(FormValue::Integer(4));
        assert!(integer.validate().is_err());
        integer.default = Some(FormValue::Integer(2));
        assert!(integer.validate().is_ok());

        let mut string = field("a", FormFieldType::String);
        string.max_length = Some(3);
        string.pattern = Some("^[a-z]+$".into());
        string.default = Some(text("abcd"));
        assert!(string.validate().is_err());
        string.default = Some(text("ab1"));
        assert!(string.validate().is_err());
        string.default = Some(text("abc"));
        assert!(string.validate().is_ok());
    }

    #[test]
    fn option_lists_are_bounded_and_unique() {
        let many: Vec<_> = (0..=MAX_OPTIONS).map(|i| option(&i.to_string())).collect();
        assert_eq!(many.len(), 201);
        assert!(ChoiceOption::validate_list(&many).is_err());
        assert!(ChoiceOption::validate_list(&many[..MAX_OPTIONS]).is_ok());
        assert!(ChoiceOption::validate_list(&[]).is_err());
        let dup = [option("a"), option("a")];
        assert!(ChoiceOption::validate_list(&dup).is_err());
        assert!(ChoiceOption::validate_list(&[option("")]).is_err());
        let long = ChoiceOption {
            description: Some("d".repeat(MAX_LABEL + 1)),
            ..option("a")
        };
        assert!(long.validate().is_err());
    }

    #[test]
    fn button_count_is_two_to_six() {
        let buttons = |n: usize| (0..n).map(|i| button(&i.to_string())).collect::<Vec<_>>();
        assert!(ChooseButton::validate_list(&buttons(1)).is_err());
        assert!(ChooseButton::validate_list(&buttons(2)).is_ok());
        assert!(ChooseButton::validate_list(&buttons(6)).is_ok());
        assert!(ChooseButton::validate_list(&buttons(7)).is_err());
    }

    #[test]
    fn form_holds_up_to_32_unique_fields() {
        let fields = |n: usize| {
            (0..n)
                .map(|i| field(&format!("f{i}"), FormFieldType::String))
                .collect::<Vec<_>>()
        };
        assert!(FormField::validate_form(&fields(32)).is_ok());
        assert!(FormField::validate_form(&fields(33)).is_err());
        assert!(FormField::validate_form(&[]).is_err());
        let dup = [
            field("a", FormFieldType::String),
            field("a", FormFieldType::Boolean),
        ];
        assert!(FormField::validate_form(&dup).is_err());
    }

    #[test]
    fn clean_strips_controls_and_keeps_newlines_only_when_multiline() {
        let input = "a\u{0}b\u{7}c\u{7f}d\u{85}e\u{9f}f\u{202e}g\u{2066}h\u{200f}i\rj\nk\tl";
        assert_eq!(PlainText::clean(input, false), "abcdefghijkl");
        assert_eq!(PlainText::clean(input, true), "abcdefghij\nk\tl");
        assert_eq!(PlainText::clean("<b>héllo</b>", false), "<b>héllo</b>");
    }

    #[test]
    fn check_answer_enforces_required() {
        let mut string = field("a", FormFieldType::String);
        assert_eq!(string.check_answer(&text("")).unwrap(), text(""));
        string.required = Some(true);
        assert!(string.check_answer(&text("")).is_err());
        assert_eq!(string.check_answer(&text("x")).unwrap(), text("x"));

        let mut multi = field("m", FormFieldType::Multichoice);
        multi.choices = choices(&["x"]);
        multi.required = Some(true);
        assert!(multi.check_answer(&FormValue::List(Vec::new())).is_err());
    }

    #[test]
    fn check_answer_coerces_and_range_checks_numbers() {
        let mut number = field("n", FormFieldType::Number);
        number.max = Some(10.0);
        assert_eq!(
            number.check_answer(&FormValue::Integer(3)).unwrap(),
            FormValue::Number(3.0)
        );
        assert!(number.check_answer(&FormValue::Integer(11)).is_err());
        assert!(number.check_answer(&FormValue::Number(f64::NAN)).is_err());
        assert!(
            number
                .check_answer(&FormValue::Number(f64::INFINITY))
                .is_err()
        );
        assert!(number.check_answer(&text("3")).is_err());

        let integer = field("i", FormFieldType::Integer);
        assert_eq!(
            integer.check_answer(&FormValue::Number(3.0)).unwrap(),
            FormValue::Integer(3)
        );
        assert!(integer.check_answer(&FormValue::Number(3.5)).is_err());
        assert!(integer.check_answer(&FormValue::Number(1e300)).is_err());
    }

    #[test]
    fn check_answer_enforces_text_and_choice_rules() {
        let mut string = field("a", FormFieldType::String);
        string.max_length = Some(3);
        string.pattern = Some("^[a-z]+$".into());
        assert!(string.check_answer(&text("abc")).is_ok());
        assert!(string.check_answer(&text("abcd")).is_err());
        assert!(string.check_answer(&text("a1")).is_err());
        assert!(string.check_answer(&text("")).is_ok());

        let big = field("b", FormFieldType::String);
        assert!(
            big.check_answer(&text(&"x".repeat(MAX_ANSWER_BYTES + 1)))
                .is_err()
        );
        assert!(
            big.check_answer(&text(&"x".repeat(MAX_ANSWER_BYTES)))
                .is_ok()
        );

        let mut multi = field("m", FormFieldType::Multichoice);
        multi.choices = choices(&["x", "y"]);
        assert!(
            multi
                .check_answer(&FormValue::List(vec!["x".into(), "y".into()]))
                .is_ok()
        );
        assert!(
            multi
                .check_answer(&FormValue::List(vec!["z".into()]))
                .is_err()
        );
        assert!(
            multi
                .check_answer(&FormValue::List(vec!["x".into(), "x".into()]))
                .is_err()
        );
        assert!(multi.check_answer(&text("x")).is_err());

        let boolean = field("b", FormFieldType::Boolean);
        assert!(boolean.check_answer(&FormValue::Bool(false)).is_ok());
        assert!(boolean.check_answer(&text("true")).is_err());
    }

    #[test]
    fn to_arg_covers_every_variant() {
        assert_eq!(FormValue::Bool(true).to_arg(), "true");
        assert_eq!(FormValue::Bool(false).to_arg(), "false");
        assert_eq!(FormValue::Integer(-42).to_arg(), "-42");
        assert_eq!(FormValue::Number(3.5).to_arg(), "3.5");
        assert_eq!(FormValue::Number(3.0).to_arg(), "3");
        assert_eq!(text("a b").to_arg(), "a b");
        assert_eq!(
            FormValue::List(vec!["a".into(), "b".into()]).to_arg(),
            "a,b"
        );
        assert_eq!(FormValue::List(Vec::new()).to_arg(), "");
    }

    #[test]
    fn form_value_json_picks_the_narrowest_variant() {
        let parse = |json: &str| serde_json::from_str::<FormValue>(json).unwrap();
        assert_eq!(parse("3"), FormValue::Integer(3));
        assert_eq!(parse("3.5"), FormValue::Number(3.5));
        assert_eq!(parse("true"), FormValue::Bool(true));
        assert_eq!(parse("\"x\""), text("x"));
        assert_eq!(parse("[\"x\"]"), FormValue::List(vec!["x".into()]));
        for value in [
            FormValue::Integer(3),
            FormValue::Number(3.5),
            FormValue::Bool(false),
            text("x"),
        ] {
            let json = serde_json::to_string(&value).unwrap();
            assert_eq!(parse(&json), value);
        }
    }

    #[test]
    fn form_field_json_uses_type_and_rejects_unknown_keys() {
        let field: FormField =
            serde_json::from_str(r#"{"name":"a","type":"multichoice","choices":[{"value":"x"}]}"#)
                .unwrap();
        assert_eq!(field.field_type, FormFieldType::Multichoice);
        assert!(
            serde_json::from_str::<FormField>(r#"{"name":"a","type":"string","x":1}"#).is_err()
        );
    }

    const HEX: &str = "00112233445566778899aabbccddeeff";

    #[test]
    fn secret_handle_parse_rejects_bad_shapes() {
        assert!(SecretHandle::parse(&format!("sec_{HEX}")).is_ok());
        assert!(SecretHandle::parse(&format!("tok_{HEX}")).is_err());
        assert!(SecretHandle::parse(HEX).is_err());
        assert!(SecretHandle::parse(&format!("sec_{}", HEX.to_uppercase())).is_err());
        assert!(SecretHandle::parse(&format!("sec_{}", &HEX[1..])).is_err());
        assert!(SecretHandle::parse(&format!("sec_{HEX}0")).is_err());
        assert!(SecretHandle::parse(&format!("sec_{}g", &HEX[1..])).is_err());
    }

    #[test]
    fn mask_in_replaces_every_handle_shaped_text_and_nothing_else() {
        let short = &HEX[1..];
        let text = format!("é sec_{HEX} b sec_{HEX}sec_{HEX} sec_{short} sec_ é");

        assert_eq!(
            SecretHandle::mask_in(&text),
            format!("é <secret> b <secret><secret> sec_{short} sec_ é")
        );
        assert_eq!(SecretHandle::mask_in("no handle"), "no handle");
        let upper = format!("sec_{}", HEX.to_uppercase());
        assert_eq!(
            SecretHandle::mask_in(&upper),
            upper,
            "upper case is no handle"
        );
    }

    #[test]
    fn secret_handle_never_prints_its_digits() {
        let handle = SecretHandle::parse(&format!("sec_{HEX}")).unwrap();
        assert_eq!(format!("{handle:?}"), "SecretHandle(<secret>)");
        assert_eq!(format!("{handle}"), "<secret>");
        let rejected = format!("sec_{}", HEX.to_uppercase());
        let message = SecretHandle::parse(&rejected).unwrap_err().to_string();
        assert!(!message.contains(&HEX[..8]) && !message.contains(&HEX[..8].to_uppercase()));
        let message = serde_json::from_str::<SecretHandle>(&format!("\"sec_{}\"", &HEX[1..]))
            .unwrap_err()
            .to_string();
        assert!(!message.contains(&HEX[..8]));
    }

    #[test]
    fn secret_handle_from_bytes_and_serde_round_trip() {
        let handle = SecretHandle::from_bytes([
            0x00, 0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88, 0x99, 0xaa, 0xbb, 0xcc, 0xdd,
            0xee, 0xff,
        ]);
        assert_eq!(handle.expose_id(), format!("sec_{HEX}"));
        let json = serde_json::to_string(&handle).unwrap();
        assert_eq!(json, format!("\"sec_{HEX}\""));
        let back: SecretHandle = serde_json::from_str(&json).unwrap();
        assert_eq!(back, handle);
        assert!(serde_json::from_str::<SecretHandle>("\"nope\"").is_err());
    }

    #[test]
    fn secret_handle_schema_is_a_patterned_string() {
        let schema = SchemaGenerator::default().into_root_schema_for::<SecretHandle>();
        let json = serde_json::to_value(&schema).unwrap();
        assert_eq!(json["type"], "string");
        assert_eq!(json["pattern"], "^sec_[0-9a-f]{32}$");
    }
}
