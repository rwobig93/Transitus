use std::collections::BTreeMap;
use std::fmt;

use serde::Deserialize;
use serde::de::value::{Error as DeError, MapAccessDeserializer, StrDeserializer};
use serde::de::{self, Deserializer, IntoDeserializer, MapAccess, Visitor};
use transitus_core::button_bar::HookArg;
use transitus_core::model::{
    AskSetting, DefaultValue, RunScope, ScopeTarget, ScriptEntry, ScriptResultWindow,
    ScriptSecretName, VaultRef,
};

use super::capabilities::{PARAMETERS_MARKER, marked_block};
use super::resolved::{VaultReader, VaultRequest};
use crate::api::{ApiError, FormChoice, FormField, FormFieldType, FormValue, MAX_LABEL, PlainText};

/// When a run asks the user for parameter values.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum AskMode {
    /// Only when a required parameter has no value and no default.
    #[default]
    Missing,
    /// On every interactive run, with the current values filled in.
    Always,
    /// Never; a required parameter without a value fails the run.
    Never,
}

/// Whether the Scripts panel opens the result window by itself when a run it started ends.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum ResultWindow {
    /// The result window opens when the run ends.
    Auto,
    /// The result window opens only when the user asks for it.
    #[default]
    Never,
}

impl From<AskSetting> for AskMode {
    fn from(setting: AskSetting) -> Self {
        match setting {
            AskSetting::Missing => Self::Missing,
            AskSetting::Always => Self::Always,
            AskSetting::Never => Self::Never,
        }
    }
}

impl From<ScriptResultWindow> for ResultWindow {
    fn from(setting: ScriptResultWindow) -> Self {
        match setting {
            ScriptResultWindow::Auto => Self::Auto,
            ScriptResultWindow::Never => Self::Never,
        }
    }
}

impl From<&DefaultValue> for FormValue {
    fn from(value: &DefaultValue) -> Self {
        match value {
            DefaultValue::Bool(value) => Self::Bool(*value),
            DefaultValue::Integer(value) => Self::Integer(*value),
            DefaultValue::Float(value) => Self::Number(*value),
            DefaultValue::Text(value) => Self::Text(value.clone()),
            DefaultValue::List(values) => Self::List(values.clone()),
        }
    }
}

impl From<&FormValue> for DefaultValue {
    fn from(value: &FormValue) -> Self {
        match value {
            FormValue::Bool(value) => Self::Bool(*value),
            FormValue::Integer(value) => Self::Integer(*value),
            FormValue::Number(value) => Self::Float(*value),
            FormValue::Text(value) => Self::Text(value.clone()),
            FormValue::List(values) => Self::List(values.clone()),
        }
    }
}

/// A user default or secret binding that was not applied, and why.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct StaleOverride {
    pub name: String,
    pub reason: String,
    /// Which part of the parameter's choices no longer fits.
    pub part: StalePart,
    /// The session or protocol profile the choice is scoped to; none for the script's own.
    pub target: Option<ScopeTarget>,
}

/// The part of a parameter's saved choices a [`StaleOverride`] is about.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum StalePart {
    /// The script no longer declares the parameter: every choice for it is stale.
    Parameter,
    /// The default no longer fits the declaration.
    Default,
    /// The script secret binding is on a parameter that is not a secret.
    Binding,
    /// The vault field cannot be read as the default: the entry or the field is gone, or its
    /// text does not fit the declaration.
    Vault,
}

/// Parameters with the user's settings for the script applied.
#[derive(Clone, Debug, PartialEq)]
pub struct AppliedSettings {
    pub parameters: Parameters,
    /// Defaults and bindings dropped because the declaration no longer accepts them.
    pub stale: Vec<StaleOverride>,
}

enum RawChoice {
    Bare(String),
    Full(FormChoice),
}

impl<'de> Deserialize<'de> for RawChoice {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        struct ChoiceVisitor;

        impl<'de> Visitor<'de> for ChoiceVisitor {
            type Value = RawChoice;

            fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.write_str("a string or a table with `value` and `label`")
            }

            fn visit_str<E: de::Error>(self, value: &str) -> Result<RawChoice, E> {
                Ok(RawChoice::Bare(value.to_owned()))
            }

            fn visit_map<A: MapAccess<'de>>(self, map: A) -> Result<RawChoice, A::Error> {
                FormChoice::deserialize(MapAccessDeserializer::new(map)).map(RawChoice::Full)
            }
        }

        deserializer.deserialize_any(ChoiceVisitor)
    }
}

impl RawChoice {
    fn into_choice(self) -> FormChoice {
        match self {
            Self::Bare(value) => FormChoice { value, label: None },
            Self::Full(choice) => choice,
        }
    }
}

/// One `[[parameter]]` table as written; becomes a [`FormField`].
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RawParameter {
    name: String,
    #[serde(rename = "type")]
    field_type: String,
    #[serde(default)]
    label: Option<String>,
    #[serde(default)]
    description: Option<String>,
    #[serde(default)]
    default: Option<FormValue>,
    #[serde(default)]
    required: Option<bool>,
    #[serde(default)]
    choices: Option<Vec<RawChoice>>,
    #[serde(default)]
    min: Option<f64>,
    #[serde(default)]
    max: Option<f64>,
    #[serde(default)]
    pattern: Option<String>,
    #[serde(default)]
    max_length: Option<usize>,
    #[serde(default)]
    multiline: Option<bool>,
    #[serde(default)]
    secret: Option<bool>,
}

impl RawParameter {
    fn into_field(self) -> Result<FormField, ApiError> {
        let name = &self.name;
        if self.secret.is_some() {
            return Err(ApiError::invalid(format!(
                "`{name}`: declare a secret parameter with type = \"secret\""
            )));
        }
        let kind: StrDeserializer<'_, DeError> = self.field_type.as_str().into_deserializer();
        let field_type = FormFieldType::deserialize(kind).map_err(|_| {
            ApiError::invalid(format!(
                "`{name}`: unknown type `{}` (string, integer, number, boolean, choice, \
                 multichoice or secret)",
                self.field_type
            ))
        })?;
        // A secret parameter is typed into a masked field and reaches the script as a handle,
        // so it may be named like the credential it is.
        if field_type != FormFieldType::Secret && HookArg::looks_like_credential(name) {
            return Err(ApiError::invalid(format!(
                "`{name}` looks like a credential; declare it with type = \"secret\" or keep it \
                 in the vault"
            )));
        }
        Ok(FormField {
            name: self.name,
            field_type,
            label: self.label,
            description: self.description,
            default: self.default,
            required: self.required,
            choices: self
                .choices
                .map(|choices| choices.into_iter().map(RawChoice::into_choice).collect()),
            min: self.min,
            max: self.max,
            pattern: self.pattern,
            max_length: self.max_length,
            multiline: self.multiline,
        })
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RawBlock {
    #[serde(default)]
    description: Option<String>,
    #[serde(default)]
    ask: AskMode,
    #[serde(default)]
    parameter: Vec<RawParameter>,
    #[serde(default)]
    result_window: ResultWindow,
}

/// Why parameter values could not be resolved; the text names the parameter.
#[derive(Clone, Debug, PartialEq, Eq, thiserror::Error)]
pub enum ParamError {
    #[error("{message}")]
    Invalid { name: String, message: String },
    #[error("the script needs `{name}`; pass it with --arg {name}=value")]
    Missing { name: String },
    #[error(
        "the script needs the secret `{name}`, which can only be typed in a Transitus window; \
         run it with --ask or from the Scripts panel"
    )]
    MissingSecret { name: String },
}

/// The values a run resolved: the `args` map the script reads, and the required parameters that
/// still have no value (always empty when the run asks for none).
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Resolved {
    pub args: BTreeMap<String, String>,
    pub missing: Vec<String>,
}

/// The typed parameters a script declares in a `transitus:parameters` comment block, read as
/// TOML right after the marker line, next to (not inside) the capability manifest:
///
/// ```lua
/// -- transitus:parameters
/// -- ask = "missing"
/// -- result_window = "auto"
/// -- [[parameter]]
/// -- name = "folder"
/// -- type = "string"
/// -- required = true
/// -- [[parameter]]
/// -- name = "mode"
/// -- type = "choice"
/// -- choices = ["fast", "safe"]
/// -- default = "safe"
/// ```
///
/// Values reach the script as the string `args` map it already reads. Each parameter is a
/// [`FormField`], so the form, the checks and the answers are the ones prompts use.
#[derive(Clone, Debug, Default, PartialEq)]
pub struct Parameters {
    ask: AskMode,
    description: Option<String>,
    fields: Vec<FormField>,
    result_window: ResultWindow,
    /// The script secret the user bound to each secret parameter that has one, by parameter.
    bound: BTreeMap<String, ScriptSecretName>,
    /// The vault fields a parameter reads its default from, by parameter, highest rank first;
    /// only the ones ranked above the default it has now. Read at run start ([`Self::with_vault`]).
    vault: BTreeMap<String, Vec<(Option<ScopeTarget>, VaultRef)>>,
}

impl Parameters {
    /// The declarations in `source`, a script whose line comments start with `comment`; none
    /// when the script has no block.
    pub fn parse(source: &str, comment: &str) -> Result<Self, ApiError> {
        let Some(body) =
            marked_block(source, comment, PARAMETERS_MARKER).map_err(|err| invalid(err.message))?
        else {
            return Ok(Self::default());
        };
        let raw: RawBlock = toml::from_str(&body).map_err(|err| invalid(err.message()))?;
        let fields = raw
            .parameter
            .into_iter()
            .map(RawParameter::into_field)
            .collect::<Result<Vec<_>, _>>()
            .map_err(|err| invalid(err.message))?;
        if !fields.is_empty() {
            FormField::validate_form(&fields).map_err(|err| invalid(err.message))?;
        }
        let description = raw
            .description
            .map(|text| Self::checked_description(&text))
            .transpose()
            .map_err(|err| invalid(err.message))?;
        Ok(Self {
            ask: raw.ask,
            description,
            fields,
            result_window: raw.result_window,
            bound: BTreeMap::new(),
            vault: BTreeMap::new(),
        })
    }

    /// The script's own one-line description, when its block declares one.
    pub fn description(&self) -> Option<&str> {
        self.description.as_deref()
    }

    fn checked_description(text: &str) -> Result<String, ApiError> {
        let text = text.trim();
        if text.is_empty() {
            return Err(ApiError::invalid("the script description is empty"));
        }
        if text.contains(['\n', '\r']) {
            return Err(ApiError::invalid(
                "the script description must be a single line",
            ));
        }
        PlainText::check_len("the script description", text, MAX_LABEL)?;
        Ok(text.to_owned())
    }

    pub fn ask(&self) -> AskMode {
        self.ask
    }

    /// Whether the script wants its result window opened when a run from the panel ends.
    pub fn result_window(&self) -> ResultWindow {
        self.result_window
    }

    pub fn is_empty(&self) -> bool {
        self.fields.is_empty()
    }

    /// The parameter names, in declaration order.
    pub fn names(&self) -> impl Iterator<Item = &str> {
        self.fields.iter().map(|field| field.name.as_str())
    }

    /// The names of the secret parameters, in declaration order.
    pub fn secret_names(&self) -> impl Iterator<Item = &str> {
        self.fields
            .iter()
            .filter(|field| field.field_type == FormFieldType::Secret)
            .map(|field| field.name.as_str())
    }

    /// The declaration of the parameter `name`.
    pub fn field(&self, name: &str) -> Option<&FormField> {
        self.fields.iter().find(|field| field.name == name)
    }

    /// These parameters with the user's choices in `entry` applied: `ask` and `result_window`
    /// where set, each chosen default in place of the declared one, and each script secret bound
    /// to a secret parameter. A default that does not fit its declaration (the parameter is
    /// gone, is a secret, or the value fails the checks of [`FormField::check_answer`]) and a
    /// binding on a parameter that is gone or is not a secret are left out and listed in
    /// [`AppliedSettings::stale`], so a script edit never makes the script unrunnable. A user
    /// default ranks below `--arg`, button arguments and form answers, as the declared default
    /// does. Only a secret parameter takes a binding: the value of any other parameter would sit
    /// in the `args` map, logs and history as text.
    ///
    /// The defaults scoped to the session and protocol profile in `scope` apply over the
    /// script's own ([`ScriptEntry::layers`]): the session's win over the profile's, which win
    /// over the script's. A scoped default the declaration refuses is stale as well, and the
    /// next one down applies.
    ///
    /// A vault field chosen for a parameter is only noted here, ranked like a default of its
    /// scope: no vault is read until [`Self::with_vault`]. One on a secret parameter is stale.
    pub fn with_settings(&self, entry: &ScriptEntry, scope: &RunScope) -> AppliedSettings {
        let mut applied = self.clone();
        let mut stale = Vec::new();
        if let Some(ask) = entry.ask {
            applied.ask = ask.into();
        }
        if let Some(result_window) = entry.result_window {
            applied.result_window = result_window.into();
        }
        let chosen = entry.layers(scope).flat_map(|(target, layer)| {
            layer
                .iter()
                .filter(|chosen| !chosen.is_empty())
                .map(move |chosen| (target, chosen))
        });
        for (target, chosen) in chosen {
            let stale_because = |part: StalePart, reason: String| StaleOverride {
                name: chosen.name.clone(),
                reason,
                part,
                target,
            };
            let Some(field) = applied
                .fields
                .iter_mut()
                .find(|field| field.name == chosen.name)
            else {
                stale.push(stale_because(
                    StalePart::Parameter,
                    "the script no longer declares this parameter".to_owned(),
                ));
                continue;
            };
            let secret = field.field_type == FormFieldType::Secret;
            if let Some(default) = &chosen.default {
                if secret {
                    stale.push(stale_because(
                        StalePart::Default,
                        "a secret parameter takes no default".to_owned(),
                    ));
                } else {
                    match field.check_answer(&FormValue::from(default)) {
                        Ok(value) => {
                            field.default = Some(value);
                            // A default ranks above the vault fields of lower scopes.
                            applied.vault.remove(&chosen.name);
                        }
                        Err(err) => stale.push(stale_because(StalePart::Default, err.message)),
                    }
                }
            }
            if let Some(vault) = &chosen.vault {
                if secret {
                    stale.push(stale_because(
                        StalePart::Vault,
                        "a secret parameter never takes a vault field".to_owned(),
                    ));
                } else {
                    applied
                        .vault
                        .entry(chosen.name.clone())
                        .or_default()
                        .insert(0, (target, vault.clone()));
                }
            }
            if let Some(name) = &chosen.secret {
                // The settings file refuses a scoped binding; one built in memory is not used.
                if target.is_some() {
                    stale.push(stale_because(
                        StalePart::Binding,
                        "a secret binding is set for the whole script".to_owned(),
                    ));
                } else if secret {
                    applied.bound.insert(chosen.name.clone(), name.clone());
                } else {
                    stale.push(stale_because(
                        StalePart::Binding,
                        "only a secret parameter can be bound to a script secret".to_owned(),
                    ));
                }
            }
        }
        AppliedSettings {
            parameters: applied,
            stale,
        }
    }

    /// The vault fields a run has to read before it decides its values: those of the parameters
    /// without a value in `provided`, which wins over them, in declaration order. Empty when no
    /// parameter reads one.
    pub fn vault_requests(&self, provided: &BTreeMap<String, String>) -> Vec<VaultRequest> {
        self.names()
            .filter(|name| !provided.contains_key(*name))
            .filter_map(|name| Some((name, self.vault.get(name)?)))
            .flat_map(|(name, refs)| {
                refs.iter().map(|(_, vault)| VaultRequest {
                    parameter: name.to_owned(),
                    vault: vault.clone(),
                })
            })
            .collect()
    }

    /// These parameters with each vault field read from `reader` as the parameter's default.
    /// Per parameter the highest ranked field that can be read and fits the declaration
    /// ([`FormField::check_answer`]) wins; one whose entry or field is gone, is empty or does
    /// not fit is listed in [`AppliedSettings::stale`] and the next one down applies, down to
    /// the user's or the declared default. Nothing is left to read afterwards.
    pub fn with_vault(&self, reader: &dyn VaultReader) -> AppliedSettings {
        let mut applied = self.clone();
        let mut stale = Vec::new();
        for (name, refs) in std::mem::take(&mut applied.vault) {
            let Some(field) = applied.fields.iter_mut().find(|field| field.name == name) else {
                continue;
            };
            for (target, vault) in refs {
                let read = reader.fields(vault.entry).and_then(|fields| {
                    let text = fields
                        .value(&vault.field)
                        .ok_or_else(|| format!("the vault entry has no {}", vault.field))?;
                    let unfit = |reason: &str| {
                        format!(
                            "the {} of the vault entry does not fit: {reason}",
                            vault.field
                        )
                    };
                    // The parse error would repeat the text; the reason names the type only.
                    let value = Self::provided_value(field, &text)
                        .map_err(|_| unfit("it is not a value of the parameter's type"))?;
                    field
                        .check_answer(&value)
                        .map_err(|err| unfit(&err.message))
                });
                match read {
                    Ok(value) => {
                        field.default = Some(value);
                        break;
                    }
                    Err(reason) => stale.push(StaleOverride {
                        name: name.clone(),
                        reason,
                        part: StalePart::Vault,
                        target,
                    }),
                }
            }
        }
        AppliedSettings {
            parameters: applied,
            stale,
        }
    }

    /// The script secret bound to the secret parameter `name`, if the user bound one.
    pub fn binding(&self, name: &str) -> Option<&ScriptSecretName> {
        self.bound.get(name)
    }

    /// Each bound secret parameter with its script secret, in declaration order.
    pub fn bindings(&self) -> impl Iterator<Item = (&FormField, &ScriptSecretName)> {
        self.fields
            .iter()
            .filter_map(|field| Some((field, self.bound.get(&field.name)?)))
    }

    /// The declarations as form fields, in declaration order.
    pub fn fields(&self) -> Vec<FormField> {
        self.fields.clone()
    }

    /// The declarations as form fields whose defaults are the values in `values` where there is
    /// one (button arguments, as text). Each value is read and checked as [`Self::resolve`] does,
    /// so one that does not fit its declaration, or is given for a secret, is an error.
    pub fn fields_with(
        &self,
        values: &BTreeMap<String, String>,
    ) -> Result<Vec<FormField>, ParamError> {
        self.fields
            .iter()
            .map(|field| {
                let Some(text) = values.get(&field.name) else {
                    return Ok(field.clone());
                };
                let value = Self::provided_value(field, text)?;
                let default = field
                    .check_answer(&value)
                    .map_err(|err| ParamError::Invalid {
                        name: field.name.clone(),
                        message: err.message,
                    })?;
                Ok(FormField {
                    default: Some(default),
                    ..field.clone()
                })
            })
            .collect()
    }

    /// Whether an interactive run should show the form: always for `ask = "always"`, never for
    /// `ask = "never"`, else when a required parameter has neither a value in `provided`, a
    /// default nor a bound script secret.
    pub fn needs_form(&self, provided: &BTreeMap<String, String>) -> bool {
        match self.ask {
            AskMode::Never => false,
            AskMode::Always => !self.fields.is_empty(),
            AskMode::Missing => self.fields.iter().any(|field| {
                field.required == Some(true)
                    && field.default.is_none()
                    && !provided.contains_key(&field.name)
                    && !self.bound.contains_key(&field.name)
            }),
        }
    }

    /// The `args` map of a run. Per parameter a value in `provided` (`--arg` or button
    /// arguments, as text) wins over one in `answers` (the form), which wins over the default;
    /// names that are not parameters pass through unchanged. Every value is checked against its
    /// declaration and written in canonical form ([`FormValue::to_arg`]).
    ///
    /// A required parameter without a value is listed in [`Resolved::missing`], or fails the
    /// run when the script declares `ask = "never"`. A bound secret parameter without an answer
    /// is neither and is left out of `args`: the run reads its script secret before it starts
    /// ([`super::BoundSecrets`]).
    pub fn resolve(
        &self,
        provided: &BTreeMap<String, String>,
        answers: Option<&BTreeMap<String, FormValue>>,
    ) -> Result<Resolved, ParamError> {
        let mut resolved = Resolved {
            args: provided.clone(),
            missing: Vec::new(),
        };
        for field in &self.fields {
            let value = match (
                provided.get(&field.name),
                answers.and_then(|answers| answers.get(&field.name)),
                &field.default,
            ) {
                (Some(text), _, _) => Some(Self::provided_value(field, text)?),
                (None, Some(answer), _) | (None, None, Some(answer)) => Some(answer.clone()),
                (None, None, None) => None,
            };
            let Some(value) = value else {
                if field.required == Some(true) && !self.bound.contains_key(&field.name) {
                    if self.ask == AskMode::Never {
                        return Err(self.missing(&field.name));
                    }
                    resolved.missing.push(field.name.clone());
                }
                continue;
            };
            let value = field
                .check_answer(&value)
                .map_err(|err| ParamError::Invalid {
                    name: field.name.clone(),
                    message: err.message,
                })?;
            resolved.args.insert(field.name.clone(), value.to_arg());
        }
        Ok(resolved)
    }

    /// The error of a required parameter `name` left without a value, saying how to give one.
    pub fn missing(&self, name: &str) -> ParamError {
        let name = name.to_owned();
        let secret = self
            .fields
            .iter()
            .any(|field| field.name == name && field.field_type == FormFieldType::Secret);
        if secret {
            ParamError::MissingSecret { name }
        } else {
            ParamError::Missing { name }
        }
    }

    /// `text`, the `args` value of `name`, as a value of the parameter's declared type. Text
    /// stays text when `name` is not declared, is a secret (its value is a handle) or does not
    /// read as its type; a number that is not finite stays text too.
    pub fn typed_arg(&self, name: &str, text: &str) -> FormValue {
        self.field(name)
            .and_then(|field| Self::provided_value(field, text).ok())
            .filter(|value| !matches!(value, FormValue::Number(number) if !number.is_finite()))
            .unwrap_or_else(|| FormValue::Text(text.to_owned()))
    }

    /// Reads a command-line value back into the field's type. A secret is never given this
    /// way: it would sit in a command line, a button or a log.
    fn provided_value(field: &FormField, text: &str) -> Result<FormValue, ParamError> {
        let wrong = |expected: &str| ParamError::Invalid {
            name: field.name.clone(),
            message: format!("`{}`: expected {expected}, got `{text}`", field.name),
        };
        Ok(match field.field_type {
            FormFieldType::Secret => {
                return Err(ParamError::Invalid {
                    name: field.name.clone(),
                    message: format!(
                        "`{}` is a secret; it is typed in the parameter form, never passed as \
                         an argument",
                        field.name
                    ),
                });
            }
            FormFieldType::String | FormFieldType::Choice => FormValue::Text(text.to_owned()),
            FormFieldType::Integer => {
                FormValue::Integer(text.parse().map_err(|_| wrong("a whole number"))?)
            }
            FormFieldType::Number => {
                FormValue::Number(text.parse().map_err(|_| wrong("a number"))?)
            }
            FormFieldType::Boolean => match text {
                "true" => FormValue::Bool(true),
                "false" => FormValue::Bool(false),
                _ => return Err(wrong("true or false")),
            },
            FormFieldType::Multichoice => FormValue::List(if text.is_empty() {
                Vec::new()
            } else {
                text.split(',').map(str::to_owned).collect()
            }),
        })
    }
}

fn invalid(detail: impl std::fmt::Display) -> ApiError {
    ApiError::invalid(format!("invalid parameter declarations: {detail}"))
}

#[cfg(test)]
mod tests;
