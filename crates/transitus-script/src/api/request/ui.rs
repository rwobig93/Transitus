use std::collections::BTreeMap;
use std::fmt;

use schemars::JsonSchema;
use serde::{Deserialize, Serialize};
use transitus_core::model::ButtonBarId;
use transitus_core::variables::REDACTED;
use zeroize::Zeroizing;

use crate::api::error::ApiError;
use crate::api::model::{ButtonBarIdSchema, TabId};
use crate::api::ui::{
    CheckOption, ChoiceOption, ChooseButton, DEFAULT_SECRET_LENGTH, FormField, FormFieldType,
    FormValue, MAX_TIMEOUT_MS, PlainText, SecretHandle, SecretRules,
};

#[derive(Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct InvokeButtonRequest {
    /// The tab the button acts on.
    pub tab: TabId,
    #[schemars(with = "ButtonBarIdSchema")]
    pub bar: ButtonBarId,
    /// Index of the button within the bar, from 0.
    pub button: u32,
    /// Answers to the `{prompt:Label|default}` questions of the button's string, by label: at
    /// most 16, each label and value at most 256 bytes with no control characters. A label the
    /// button does not ask is refused, and so is any answer for a button without prompts.
    #[serde(default)]
    pub answers: Option<BTreeMap<String, String>>,
    /// Answers every prompt that `answers` leaves out with its default; without it such a
    /// prompt fails the call, naming the labels. Off by default.
    #[serde(default)]
    pub use_defaults: bool,
}

/// The answers are typed values that may be passwords, so only their labels are shown.
impl fmt::Debug for InvokeButtonRequest {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("InvokeButtonRequest")
            .field("tab", &self.tab)
            .field("bar", &self.bar)
            .field("button", &self.button)
            .field("answers", &self.answers.as_ref().map(RedactedLabels))
            .field("use_defaults", &self.use_defaults)
            .finish()
    }
}

/// A map of answers as its labels, each with [`REDACTED`] for the value.
struct RedactedLabels<'a, V>(&'a BTreeMap<String, V>);

impl<V> fmt::Debug for RedactedLabels<'_, V> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_map()
            .entries(self.0.keys().map(|label| (label, REDACTED)))
            .finish()
    }
}

/// The answers a script gives to the prompts of a button it invokes, validated: at most
/// [`Self::MAX_ANSWERS`], each label and value at most [`Self::MAX_BYTES`] bytes without
/// control characters. `Debug` shows only the labels and the values are wiped when dropped.
#[derive(Clone, Default, PartialEq, Eq)]
pub struct ButtonAnswers {
    values: BTreeMap<String, Zeroizing<String>>,
    use_defaults: bool,
}

impl ButtonAnswers {
    pub const MAX_ANSWERS: usize = 16;
    pub const MAX_BYTES: usize = 256;

    /// Checks the `answers` and `use_defaults` of an [`InvokeButtonRequest`]. Fails
    /// `InvalidRequest`; a message never repeats a value.
    pub fn new(
        answers: Option<BTreeMap<String, String>>,
        use_defaults: bool,
    ) -> Result<Self, ApiError> {
        let answers = answers.unwrap_or_default();
        if answers.len() > Self::MAX_ANSWERS {
            return Err(ApiError::invalid(format!(
                "at most {} answers are allowed",
                Self::MAX_ANSWERS
            )));
        }
        let mut values = BTreeMap::new();
        for (label, value) in answers {
            Self::check("an answer label", &label, None)?;
            Self::check("the answer", &value, Some(&label))?;
            values.insert(label, Zeroizing::new(value));
        }
        Ok(Self {
            values,
            use_defaults,
        })
    }

    fn check(what: &str, text: &str, label: Option<&str>) -> Result<(), ApiError> {
        let of = label.map_or_else(String::new, |label| format!(" for `{label}`"));
        if text.len() > Self::MAX_BYTES {
            return Err(ApiError::invalid(format!(
                "{what}{of} is longer than {} bytes",
                Self::MAX_BYTES
            )));
        }
        if PlainText::clean(text, false) != text {
            return Err(ApiError::invalid(format!(
                "{what}{of} contains control characters"
            )));
        }
        Ok(())
    }

    /// Whether no answer was given; `use_defaults` is not an answer.
    pub fn is_empty(&self) -> bool {
        self.values.is_empty()
    }

    /// Whether a prompt without an answer takes its default.
    pub fn use_defaults(&self) -> bool {
        self.use_defaults
    }

    /// The answered labels in order.
    pub fn labels(&self) -> impl Iterator<Item = &str> {
        self.values.keys().map(String::as_str)
    }

    pub fn get(&self, label: &str) -> Option<&str> {
        self.values.get(label).map(|value| value.as_str())
    }
}

impl fmt::Debug for ButtonAnswers {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ButtonAnswers")
            .field("answers", &RedactedLabels(&self.values))
            .field("use_defaults", &self.use_defaults)
            .finish()
    }
}

/// Asks a yes/no question. Every `ui.*` request takes the optional `title` (at most 120
/// characters), `message` (at most 4000), `tab` (opens the dialog in the window showing that
/// tab; the most recently used window when absent) and `timeout_ms` (1 to 86 400 000; without
/// it only the run's own limit bounds the wait). All text is shown as plain text.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct ConfirmRequest {
    #[serde(default)]
    pub title: Option<String>,
    #[serde(default)]
    pub message: Option<String>,
    #[serde(default)]
    pub tab: Option<TabId>,
    /// Give up after this many milliseconds (at most one day).
    #[serde(default)]
    #[schemars(range(min = 1, max = MAX_TIMEOUT_MS))]
    pub timeout_ms: Option<u64>,
    /// The Yes button's text.
    #[serde(default)]
    pub yes_label: Option<String>,
    /// The No button's text.
    #[serde(default)]
    pub no_label: Option<String>,
    /// Yes is a destructive action: it is styled as one and No has the initial focus.
    #[serde(default)]
    pub danger: bool,
    /// The answer of an unattended run.
    #[serde(default)]
    pub default: Option<bool>,
}

/// Asks for one entry of a list; takes the common `ui.*` fields (see `ui.confirm`).
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct SelectRequest {
    #[serde(default)]
    pub title: Option<String>,
    #[serde(default)]
    pub message: Option<String>,
    #[serde(default)]
    pub tab: Option<TabId>,
    /// Give up after this many milliseconds (at most one day).
    #[serde(default)]
    #[schemars(range(min = 1, max = MAX_TIMEOUT_MS))]
    pub timeout_ms: Option<u64>,
    /// 1 to 200 entries with unique values.
    pub options: Vec<ChoiceOption>,
    /// The value selected first and the answer of an unattended run.
    #[serde(default)]
    pub default: Option<String>,
    /// Show a filter box (always shown for long lists).
    #[serde(default)]
    pub filter: bool,
}

/// Asks the user to press one of 2 to 6 buttons; takes the common `ui.*` fields (see
/// `ui.confirm`).
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct ChooseRequest {
    #[serde(default)]
    pub title: Option<String>,
    #[serde(default)]
    pub message: Option<String>,
    #[serde(default)]
    pub tab: Option<TabId>,
    /// Give up after this many milliseconds (at most one day).
    #[serde(default)]
    #[schemars(range(min = 1, max = MAX_TIMEOUT_MS))]
    pub timeout_ms: Option<u64>,
    /// 2 to 6 buttons with unique values.
    pub buttons: Vec<ChooseButton>,
    /// The answer of an unattended run.
    #[serde(default)]
    pub default: Option<String>,
}

/// Asks the user to check entries of a list; takes the common `ui.*` fields (see
/// `ui.confirm`).
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct ChecklistRequest {
    #[serde(default)]
    pub title: Option<String>,
    #[serde(default)]
    pub message: Option<String>,
    #[serde(default)]
    pub tab: Option<TabId>,
    /// Give up after this many milliseconds (at most one day).
    #[serde(default)]
    #[schemars(range(min = 1, max = MAX_TIMEOUT_MS))]
    pub timeout_ms: Option<u64>,
    /// 1 to 200 entries with unique values; those `checked` start checked and are the answer
    /// of an unattended run.
    pub options: Vec<CheckOption>,
    /// The fewest entries to check.
    #[serde(default)]
    pub min: Option<u32>,
    /// The most entries to check.
    #[serde(default)]
    pub max: Option<u32>,
}

/// Asks for a line or more of text; takes the common `ui.*` fields (see `ui.confirm`). For a
/// password use `ui.secret` or a `secret` form field, never this.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct InputRequest {
    #[serde(default)]
    pub title: Option<String>,
    #[serde(default)]
    pub message: Option<String>,
    #[serde(default)]
    pub tab: Option<TabId>,
    /// Give up after this many milliseconds (at most one day).
    #[serde(default)]
    #[schemars(range(min = 1, max = MAX_TIMEOUT_MS))]
    pub timeout_ms: Option<u64>,
    /// The text field's label.
    #[serde(default)]
    pub label: Option<String>,
    /// The text the field starts with and the answer of an unattended run.
    #[serde(default)]
    pub default: Option<String>,
    /// Shown in the empty field.
    #[serde(default)]
    pub placeholder: Option<String>,
    /// The field takes several lines.
    #[serde(default)]
    pub multiline: bool,
    /// A regex a non-empty answer must match somewhere (anchor it with `^` and `$`).
    #[serde(default)]
    pub pattern: Option<String>,
    /// Longest answer, in characters (1 to 4096).
    #[serde(default)]
    pub max_length: Option<usize>,
}

impl InputRequest {
    /// The answer rules as one string form field, so input and form answers follow one set.
    pub(crate) fn as_field(&self) -> FormField {
        FormField {
            name: "value".into(),
            field_type: FormFieldType::String,
            label: None,
            description: None,
            default: self.default.clone().map(FormValue::Text),
            required: None,
            choices: None,
            min: None,
            max: None,
            pattern: self.pattern.clone(),
            max_length: self.max_length,
            multiline: self.multiline.then_some(true),
        }
    }
}

/// Asks for several typed values in one dialog; takes the common `ui.*` fields (see
/// `ui.confirm`).
#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct FormRequest {
    #[serde(default)]
    pub title: Option<String>,
    #[serde(default)]
    pub message: Option<String>,
    #[serde(default)]
    pub tab: Option<TabId>,
    /// Give up after this many milliseconds (at most one day).
    #[serde(default)]
    #[schemars(range(min = 1, max = MAX_TIMEOUT_MS))]
    pub timeout_ms: Option<u64>,
    /// 1 to 32 fields with unique names; their defaults are the answer of an unattended run.
    pub fields: Vec<FormField>,
    /// The submit button's text.
    #[serde(default)]
    pub submit_label: Option<String>,
}

/// Asks for a secret such as a password in a masked field; takes the common `ui.*` fields (see
/// `ui.confirm`). The script gets a handle, never the text: Transitus keeps the secret in memory
/// for this run only and types it only as the `secret_input` of `tabs.run_command`. There is no
/// default, so an unattended run fails `unavailable`.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct SecretRequest {
    #[serde(default)]
    pub title: Option<String>,
    #[serde(default)]
    pub message: Option<String>,
    #[serde(default)]
    pub tab: Option<TabId>,
    /// Give up after this many milliseconds (at most one day).
    #[serde(default)]
    #[schemars(range(min = 1, max = MAX_TIMEOUT_MS))]
    pub timeout_ms: Option<u64>,
    /// The field's label.
    #[serde(default)]
    pub label: Option<String>,
    /// Ask twice and accept only the same text both times.
    #[serde(default)]
    pub confirm: bool,
    /// Shortest answer in characters, 0 to `max_length` (default 1).
    #[serde(default)]
    pub min_length: Option<usize>,
    /// Longest answer in characters, 1 to 1024 (default 256).
    #[serde(default)]
    #[schemars(range(min = 1, max = 1024))]
    pub max_length: Option<usize>,
}

impl SecretRequest {
    /// What the typed secret must be.
    pub fn rules(&self) -> SecretRules {
        SecretRules {
            min_length: self.min_length.unwrap_or(1),
            max_length: self.max_length.unwrap_or(DEFAULT_SECRET_LENGTH),
        }
    }
}

/// The answer to `ui.confirm`; No, Escape and closing the dialog are `false`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct Confirmed {
    pub confirmed: bool,
}

/// The answer to `ui.select`, `ui.choose` and `ui.input`; `value` is present only when
/// `submitted`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct Picked {
    /// False when the user dismissed the dialog.
    pub submitted: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub value: Option<String>,
}

/// The answer to `ui.checklist`; `values` (in option order) is present only when `submitted`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct Checked {
    /// False when the user dismissed the dialog.
    pub submitted: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub values: Option<Vec<String>>,
}

/// The answer to `ui.form`; `values` is present only when `submitted` and holds one entry per
/// field that has a value, in the field's type. A `secret` field's value is a secret handle.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize, JsonSchema)]
pub struct FormAnswer {
    /// False when the user dismissed the dialog.
    pub submitted: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub values: Option<BTreeMap<String, FormValue>>,
}

/// The answer to `ui.secret`; `handle` is present only when `submitted`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct SecretAnswer {
    /// False when the user dismissed the dialog.
    pub submitted: bool,
    /// Stands for the typed secret in this run; pass it as `secret_input.handle` of
    /// `tabs.run_command`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub handle: Option<SecretHandle>,
}
