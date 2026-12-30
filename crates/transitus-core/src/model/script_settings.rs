//! What a user chose for one script, kept apart from the script: [`ScriptEntry`] holds the
//! choices, [`ScriptSettings`] the file of them (`script-settings.toml` in the config folder),
//! keyed by [`ScriptIdentity`]. Built-in scripts are read-only and library scripts get edited,
//! so the choices live here and survive an edit of the script.
//!
//! ```toml
//! version = 1
//!
//! [[script]]
//! id = "network/backup.lua"
//! ask = "always"
//! result_window = "auto"
//!
//! [[script.parameter]]
//! name = "folder"
//! default = "/srv"
//! secret = "netbox-token"
//!
//! [[script.scope]]
//! session = "1b4e28ba-2fa1-11d2-883f-0016d3cca427"
//!
//! [[script.scope.parameter]]
//! name = "folder"
//! default = "/srv/web"
//! ```
//!
//! A parameter that is not a secret may read its default from a vault entry field when a run
//! starts, written in place of `default`:
//!
//! ```toml
//! [[script.parameter]]
//! name = "server"
//! vault = { entry = "6f1c0e2a-1b2c-4d5e-8f90-123456789abc", field = "host" }
//! ```
//!
//! The types are neutral (no script host types), so the script host converts them. A secret's
//! value is never stored here: a parameter holds only the [`ScriptSecretName`] bound to it, and
//! a vault field only the entry's id and the field's name ([`VaultField`] has no secret field).
//!
//! Anything wrong with the file (TOML errors, an unknown key, a bad identity or secret name, a
//! script listed twice, a limit exceeded) makes the whole file ignored; [`ScriptSettings::update`]
//! refuses to rewrite such a file, so nothing the user typed is lost. A build from before a key
//! existed sees it as unknown, so it ignores a file that uses the key.

use std::collections::BTreeMap;
use std::fmt;
use std::fs;
use std::io::{self, Read};
use std::path::{Path, PathBuf};
use std::time::{Duration, SystemTime};

use serde::{Deserialize, Serialize};

use super::script_secret::{ScriptIdentity, ScriptSecretName};
use super::script_triggers::ScriptTriggers;
use super::{CredentialRef, ProtocolProfileId, SessionId};
use crate::storage::{AtomicWriteError, AtomicWriter, FileLock, LockError, ensure_private_dir};

/// When a run asks for parameter values; the script's own `ask` key, overridden.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum AskSetting {
    Missing,
    Always,
    Never,
}

/// Whether the result window opens by itself when a run ends; the script's own
/// `result_window` key, overridden.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum ScriptResultWindow {
    Auto,
    Never,
}

/// A parameter default as stored. The variant order is the order TOML values are tried in, so
/// `3` is an integer and `3.5` a float.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(untagged)]
pub enum DefaultValue {
    Bool(bool),
    Integer(i64),
    Float(f64),
    Text(String),
    List(Vec<String>),
}

impl DefaultValue {
    /// The size the value takes as one argument: text as is, a list joined with `,`.
    fn arg_len(&self) -> usize {
        match self {
            Self::Text(text) => text.len(),
            Self::List(items) => {
                items.iter().map(String::len).sum::<usize>() + items.len().saturating_sub(1)
            }
            Self::Bool(_) | Self::Integer(_) | Self::Float(_) => 0,
        }
    }
}

/// A non-secret field of a vault entry a parameter default can be read from. There is no
/// variant for the password or any other secret: those values would reach the `args` map, logs
/// and the run history as text. Written as `"username"`, `"host"`, `"label"`, `"tags"` or
/// `{ custom = "<field name>" }`.
#[derive(Clone, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum VaultField {
    Username,
    Host,
    Label,
    /// The entry's tags in their stored order, joined with `, `.
    Tags,
    /// A custom field of the entry, by its name.
    Custom(String),
}

impl VaultField {
    /// The longest custom field name, as the vault allows it.
    pub const MAX_CUSTOM_CHARS: usize = 128;

    /// Why the field cannot be saved, if it cannot.
    fn problem(&self) -> Option<&'static str> {
        match self {
            Self::Custom(name) if name.trim().is_empty() => Some("names no custom field"),
            Self::Custom(name) if name.chars().count() > Self::MAX_CUSTOM_CHARS => {
                Some("names a custom field longer than 128 characters")
            }
            Self::Custom(name) if name.chars().any(char::is_control) => {
                Some("names a custom field with a control character")
            }
            _ => None,
        }
    }
}

impl fmt::Display for VaultField {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Username => f.write_str("username"),
            Self::Host => f.write_str("host"),
            Self::Label => f.write_str("label"),
            Self::Tags => f.write_str("tags"),
            Self::Custom(name) => write!(f, "custom field `{name}`"),
        }
    }
}

/// A parameter default read from a field of a vault entry when a run starts. Only the entry's
/// id is stored, never a value.
#[derive(Clone, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct VaultRef {
    pub entry: CredentialRef,
    pub field: VaultField,
}

/// The user's choices for one parameter: a default, a vault field read as the default when a
/// run starts, or the script secret bound to a secret parameter. A vault field is never set
/// together with a default or a secret binding.
#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ParamOverride {
    pub name: String,
    /// Replaces the declared default.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub default: Option<DefaultValue>,
    /// The script secret bound to a secret parameter.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub secret: Option<ScriptSecretName>,
    /// The vault entry field read as the default when a run starts.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub vault: Option<VaultRef>,
}

impl ParamOverride {
    pub fn is_empty(&self) -> bool {
        self.default.is_none() && self.secret.is_none() && self.vault.is_none()
    }
}

/// What scoped parameter defaults apply to: one saved session or one protocol profile.
///
/// Ids are those of the store and travel in a native export as they are, like the session ids
/// of a trigger. An id that matches no session or profile here applies to nothing.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ScopeTarget {
    Session(SessionId),
    Profile(ProtocolProfileId),
}

impl fmt::Display for ScopeTarget {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Session(id) => write!(f, "session {}", id.0),
            Self::Profile(id) => write!(f, "protocol profile {}", id.0),
        }
    }
}

/// Parameter defaults for the runs on one session or protocol profile, written as a
/// `[[script.scope]]` table with `session` or `profile` and its own `[[script.scope.parameter]]`
/// tables. A scoped parameter takes only a default: secret bindings are set per script.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(try_from = "SavedScope", into = "SavedScope")]
pub struct ScriptScope {
    pub target: ScopeTarget,
    pub parameters: Vec<ParamOverride>,
}

impl ScriptScope {
    pub fn new(target: ScopeTarget) -> Self {
        Self {
            target,
            parameters: Vec::new(),
        }
    }

    pub fn is_empty(&self) -> bool {
        self.parameters.iter().all(ParamOverride::is_empty)
    }
}

/// A [`ScriptScope`] as the file holds it.
#[derive(Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct SavedScope {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    session: Option<SessionId>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    profile: Option<ProtocolProfileId>,
    #[serde(default, rename = "parameter", skip_serializing_if = "Vec::is_empty")]
    parameters: Vec<ParamOverride>,
}

impl TryFrom<SavedScope> for ScriptScope {
    type Error = EntryProblem;

    fn try_from(saved: SavedScope) -> Result<Self, EntryProblem> {
        let target = match (saved.session, saved.profile) {
            (Some(id), None) => ScopeTarget::Session(id),
            (None, Some(id)) => ScopeTarget::Profile(id),
            _ => return Err(EntryProblem::ScopeTarget),
        };
        Ok(Self {
            target,
            parameters: saved.parameters,
        })
    }
}

impl From<ScriptScope> for SavedScope {
    fn from(scope: ScriptScope) -> Self {
        let (session, profile) = match scope.target {
            ScopeTarget::Session(id) => (Some(id), None),
            ScopeTarget::Profile(id) => (None, Some(id)),
        };
        Self {
            session,
            profile,
            parameters: scope.parameters,
        }
    }
}

/// The saved session a run targets and that session's protocol profile: they pick the scoped
/// defaults that apply. Empty for a run without a target session. Profiles applied by tags never
/// count.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct RunScope {
    pub session: Option<SessionId>,
    pub profile: Option<ProtocolProfileId>,
}

impl RunScope {
    /// The targets whose defaults apply, lowest rank first.
    fn targets(&self) -> impl Iterator<Item = ScopeTarget> {
        self.profile
            .map(ScopeTarget::Profile)
            .into_iter()
            .chain(self.session.map(ScopeTarget::Session))
    }
}

/// The default a parameter takes under a [`RunScope`], before the script's declaration checks
/// it.
#[derive(Clone, Copy, Debug, PartialEq)]
pub struct EffectiveDefault<'a> {
    pub value: &'a DefaultValue,
    /// The scope the value is set for; none for the script's own default.
    pub from: Option<ScopeTarget>,
}

/// Everything the user chose for one script. A field added later is optional, so older files
/// keep loading.
#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ScriptEntry {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ask: Option<AskSetting>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub result_window: Option<ScriptResultWindow>,
    #[serde(default, rename = "parameter", skip_serializing_if = "Vec::is_empty")]
    pub parameters: Vec<ParamOverride>,
    /// When the script runs by itself, and the triggers kept that cannot be read.
    #[serde(
        default,
        rename = "trigger",
        skip_serializing_if = "ScriptTriggers::is_empty"
    )]
    pub triggers: ScriptTriggers,
    /// Defaults for the runs on one session or protocol profile, at most one per target.
    #[serde(default, rename = "scope", skip_serializing_if = "Vec::is_empty")]
    pub scopes: Vec<ScriptScope>,
}

impl ScriptEntry {
    /// Nothing chosen: the script runs as declared.
    pub fn is_empty(&self) -> bool {
        self.ask.is_none()
            && self.result_window.is_none()
            && self.parameters.iter().all(ParamOverride::is_empty)
            && self.triggers.is_empty()
            && self.scopes.iter().all(ScriptScope::is_empty)
    }

    pub fn scope(&self, target: ScopeTarget) -> Option<&ScriptScope> {
        self.scopes.iter().find(|scope| scope.target == target)
    }

    /// The scoped defaults for `target`, added empty when there are none yet.
    pub fn scope_mut(&mut self, target: ScopeTarget) -> &mut ScriptScope {
        let index = match self.scopes.iter().position(|scope| scope.target == target) {
            Some(index) => index,
            None => {
                self.scopes.push(ScriptScope::new(target));
                self.scopes.len() - 1
            }
        };
        &mut self.scopes[index]
    }

    /// Keeps the scopes whose target `keep` accepts. Scopes of deleted sessions and profiles
    /// apply to nothing; a caller that knows which still exist drops them with this before it
    /// saves the script's choices.
    pub fn retain_scopes(&mut self, mut keep: impl FnMut(ScopeTarget) -> bool) {
        self.scopes.retain(|scope| keep(scope.target));
    }

    /// The parameter choices that apply under `scope`, lowest rank first: the script's own, then
    /// the protocol profile's, then the session's, each with the scope it is set for.
    pub fn layers(
        &self,
        scope: &RunScope,
    ) -> impl Iterator<Item = (Option<ScopeTarget>, &[ParamOverride])> {
        let scoped = scope.targets().filter_map(|target| {
            let scope = self.scope(target)?;
            Some((Some(target), scope.parameters.as_slice()))
        });
        std::iter::once((None, self.parameters.as_slice())).chain(scoped)
    }

    /// The default each parameter takes under `scope`, by name: the session's wins over the
    /// protocol profile's, which wins over the script's own. Secret bindings are not defaults
    /// and are left out. The script's declaration still has to accept the value.
    pub fn overrides_for(&self, scope: &RunScope) -> BTreeMap<&str, EffectiveDefault<'_>> {
        let mut effective = BTreeMap::new();
        for (from, layer) in self.layers(scope) {
            for param in layer {
                if let Some(value) = &param.default {
                    effective.insert(param.name.as_str(), EffectiveDefault { value, from });
                }
            }
        }
        effective
    }

    pub fn parameter(&self, name: &str) -> Option<&ParamOverride> {
        self.parameters.iter().find(|param| param.name == name)
    }

    /// Whether any parameter, of the script or of a scope, reads a vault field.
    pub fn binds_vault(&self) -> bool {
        self.parameters
            .iter()
            .chain(self.scopes.iter().flat_map(|scope| &scope.parameters))
            .any(|param| param.vault.is_some())
    }

    /// The choices for `name`, added empty when there are none yet.
    pub fn parameter_mut(&mut self, name: &str) -> &mut ParamOverride {
        let index = match self.parameters.iter().position(|param| param.name == name) {
            Some(index) => index,
            None => {
                self.parameters.push(ParamOverride {
                    name: name.to_owned(),
                    ..ParamOverride::default()
                });
                self.parameters.len() - 1
            }
        };
        &mut self.parameters[index]
    }

    /// Drops parameter choices and scopes that choose nothing.
    fn compact(&mut self) {
        self.parameters.retain(|param| !param.is_empty());
        for scope in &mut self.scopes {
            scope.parameters.retain(|param| !param.is_empty());
        }
        self.scopes.retain(|scope| !scope.parameters.is_empty());
    }

    /// Checks the limits a saved entry keeps: parameter count, names and default values, the
    /// same per scope, one scope per target, and no secret binding in a scope.
    pub fn check(&self) -> Result<(), EntryProblem> {
        Self::check_parameters(&self.parameters)?;
        if self.scopes.len() > ScriptSettings::MAX_SCOPES_PER_SCRIPT {
            return Err(EntryProblem::TooManyScopes(
                ScriptSettings::MAX_SCOPES_PER_SCRIPT,
            ));
        }
        for (index, scope) in self.scopes.iter().enumerate() {
            let target = scope.target;
            if self.scopes[..index]
                .iter()
                .any(|seen| seen.target == target)
            {
                return Err(EntryProblem::DuplicateScope { target });
            }
            Self::check_parameters(&scope.parameters).map_err(|problem| EntryProblem::InScope {
                target,
                source: Box::new(problem),
            })?;
            if let Some(param) = scope.parameters.iter().find(|param| param.secret.is_some()) {
                return Err(EntryProblem::ScopeSecret {
                    target,
                    name: param.name.clone(),
                });
            }
        }
        Ok(())
    }

    fn check_parameters(parameters: &[ParamOverride]) -> Result<(), EntryProblem> {
        if parameters.len() > ScriptSettings::MAX_PARAMS_PER_SCRIPT {
            return Err(EntryProblem::TooManyParameters(
                ScriptSettings::MAX_PARAMS_PER_SCRIPT,
            ));
        }
        for (index, param) in parameters.iter().enumerate() {
            if !Self::name_ok(&param.name) {
                return Err(EntryProblem::ParameterName);
            }
            if parameters[..index]
                .iter()
                .any(|seen| seen.name == param.name)
            {
                return Err(EntryProblem::DuplicateParameter(param.name.clone()));
            }
            let problem = match &param.default {
                Some(DefaultValue::Float(value)) if !value.is_finite() => {
                    Some("is not a finite number")
                }
                Some(value) if value.arg_len() > ScriptSettings::MAX_ANSWER_BYTES => {
                    Some("is longer than 4096 bytes")
                }
                _ => None,
            };
            if let Some(problem) = problem {
                return Err(EntryProblem::DefaultValue {
                    name: param.name.clone(),
                    problem,
                });
            }
            if let Some(vault) = &param.vault {
                if param.default.is_some() || param.secret.is_some() {
                    return Err(EntryProblem::VaultWithDefault(param.name.clone()));
                }
                if let Some(problem) = vault.field.problem() {
                    return Err(EntryProblem::VaultField {
                        name: param.name.clone(),
                        problem,
                    });
                }
            }
        }
        Ok(())
    }

    fn name_ok(name: &str) -> bool {
        let mut chars = name.chars();
        chars
            .next()
            .is_some_and(|c| c.is_ascii_alphabetic() || c == '_')
            && name.len() <= 64
            && chars.all(|c| c.is_ascii_alphanumeric() || c == '_' || c == '-')
    }
}

/// Which limit a [`ScriptEntry`] or saved scope breaks.
#[derive(Clone, Debug, PartialEq, Eq, thiserror::Error)]
pub enum EntryProblem {
    #[error("a scope names either a `session` or a `profile`")]
    ScopeTarget,
    #[error("it has more than {0} scopes")]
    TooManyScopes(usize),
    #[error("the {target} has more than one scope")]
    DuplicateScope { target: ScopeTarget },
    #[error("the scope of the {target}: {source}")]
    InScope {
        target: ScopeTarget,
        source: Box<EntryProblem>,
    },
    #[error(
        "the scope of the {target} binds `{name}` to a secret; a secret binding is set for the \
         whole script, not per session or profile"
    )]
    ScopeSecret { target: ScopeTarget, name: String },
    #[error("it has more than {0} parameters")]
    TooManyParameters(usize),
    #[error("a parameter name is not [A-Za-z_][A-Za-z0-9_-]{{0,63}}")]
    ParameterName,
    #[error("`{0}` is listed more than once")]
    DuplicateParameter(String),
    #[error("the default of `{name}` {problem}")]
    DefaultValue { name: String, problem: &'static str },
    #[error(
        "`{0}` takes a vault field together with a default or a secret binding; it takes one of \
         them"
    )]
    VaultWithDefault(String),
    #[error("the vault field of `{name}` {problem}")]
    VaultField { name: String, problem: &'static str },
}

/// Why one `[[script]]` table of the settings file is refused.
#[derive(Clone, Debug, PartialEq, Eq, thiserror::Error)]
pub enum ScriptTableProblem {
    #[error("{0}")]
    Identity(String),
    #[error("`id` is not a string")]
    IdNotString,
    #[error("it has no `id`")]
    NoId,
    #[error("{0}")]
    Toml(String),
    #[error("{0}")]
    Entry(#[from] EntryProblem),
    #[error("`{0}` is listed more than once")]
    Duplicate(ScriptIdentity),
}

/// Why the settings file cannot be used.
#[derive(Clone, Debug, PartialEq, Eq, thiserror::Error)]
pub enum SettingsProblem {
    #[error("it cannot be read: {0}")]
    Read(String),
    #[error("it is larger than {0} KiB")]
    TooLarge(u64),
    #[error("it is not UTF-8 text")]
    NotUtf8,
    #[error("{0}")]
    Toml(String),
    #[error("`version = {found}` is not supported (expected {expected})")]
    Version { found: u32, expected: u32 },
    #[error("it has more than {0} scripts")]
    TooManyScripts(usize),
    #[error("script {index}: {problem}")]
    Script {
        index: usize,
        problem: ScriptTableProblem,
    },
}

/// Why a caller's change to a script's entry is refused: the text the caller gives.
#[derive(Clone, Debug, PartialEq, Eq, thiserror::Error)]
#[error("{0}")]
pub struct ChangeRefused(pub String);

/// Why the settings could not be saved.
#[derive(Debug, thiserror::Error)]
pub enum ScriptSettingsError {
    /// The file on disk or the new entry breaks a rule; nothing was written.
    #[error("{}: {message}", path.display())]
    Invalid { path: PathBuf, message: String },
    #[error("{}: {source}", path.display())]
    Io { path: PathBuf, source: io::Error },
    #[error(transparent)]
    Lock(#[from] LockError),
    #[error(transparent)]
    Write(#[from] AtomicWriteError),
}

/// The file's size and modification time: changes whenever it is saved. For caches of what was
/// read from it.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct SettingsStamp {
    len: u64,
    modified: Option<SystemTime>,
}

/// The settings file of a config folder. Reading never takes the lock; saving does, so the app
/// and the command line do not lose each other's changes.
#[derive(Clone, Debug)]
pub struct ScriptSettings {
    file: PathBuf,
}

impl ScriptSettings {
    /// The file's name in the config folder.
    pub const FILE_NAME: &'static str = "script-settings.toml";
    /// The most scripts one file may hold.
    pub const MAX_SCRIPTS: usize = 1024;
    /// The most parameters one script may hold (a form's field limit).
    pub const MAX_PARAMS_PER_SCRIPT: usize = 32;
    /// The most scopes one script may hold.
    pub const MAX_SCOPES_PER_SCRIPT: usize = 1024;
    /// The largest file read or written.
    pub const MAX_FILE_BYTES: u64 = 256 * 1024;
    /// The longest default, as one argument.
    pub const MAX_ANSWER_BYTES: usize = 4096;
    const VERSION: u32 = 1;
    const LOCK_TIMEOUT: Duration = Duration::from_secs(5);

    pub fn new(file: PathBuf) -> Self {
        Self { file }
    }

    /// The settings file of the config folder `config_dir`.
    pub fn in_config_dir(config_dir: &Path) -> Self {
        Self::new(config_dir.join(Self::FILE_NAME))
    }

    pub fn file(&self) -> &Path {
        &self.file
    }

    /// Reads the file now. A missing file has no entries and is no problem.
    pub fn load(&self) -> LoadedSettings {
        LoadedSettings {
            entries: self.read().map_err(LoadFailure::from),
        }
    }

    /// The file's state now; the default for a missing file.
    pub fn stamp(&self) -> SettingsStamp {
        fs::metadata(&self.file)
            .map(|meta| SettingsStamp {
                len: meta.len(),
                modified: meta.modified().ok(),
            })
            .unwrap_or_default()
    }

    /// Changes the entry of `identity` under the lock: reads the file again, applies `change`,
    /// drops the entry when it chose nothing and writes the file atomically (removing it when no
    /// entry is left). An invalid file or an entry breaking a limit is refused with nothing
    /// written; triggers `change` only switches or removes are written back as they are, valid or
    /// not ([`ScriptTriggers::validate_change`]). Blocks while another writer holds the lock, so
    /// call it from a blocking thread.
    pub fn update(
        &self,
        identity: &ScriptIdentity,
        change: impl FnOnce(&mut ScriptEntry),
    ) -> Result<(), ScriptSettingsError> {
        let mut change = Some(change);
        self.update_many(std::slice::from_ref(identity), |_, entry| {
            if let Some(change) = change.take() {
                change(entry);
            }
            Ok(())
        })
    }

    /// Changes the entries of several scripts in one locked, atomic write: `change` runs on the
    /// entry of each of `identities` (listed once each), which starts empty for a script the file
    /// does not hold yet. An entry that chose nothing is dropped, as in [`Self::update`]. An error
    /// from `change`, an invalid file or an entry breaking a limit refuses the whole change with
    /// nothing written. Blocks while another writer holds the lock, so call it from a blocking
    /// thread.
    pub fn update_many(
        &self,
        identities: &[ScriptIdentity],
        mut change: impl FnMut(&ScriptIdentity, &mut ScriptEntry) -> Result<(), ChangeRefused>,
    ) -> Result<(), ScriptSettingsError> {
        let invalid = |problem: String| ScriptSettingsError::Invalid {
            path: self.file.clone(),
            message: problem,
        };
        let dir = self.file.parent().unwrap_or_else(|| Path::new("."));
        ensure_private_dir(dir).map_err(|err| ScriptSettingsError::Io {
            path: dir.to_owned(),
            source: err,
        })?;
        let _lock = FileLock::acquire_timeout(dir, Self::LOCK_TIMEOUT)?;

        let mut entries = self.read().map_err(|err| invalid(err.to_string()))?;
        for identity in identities {
            let mut entry = entries.remove(identity).unwrap_or_default();
            let stored_triggers = entry.triggers.clone();
            change(identity, &mut entry).map_err(|err| invalid(err.to_string()))?;
            entry.compact();
            entry
                .check()
                .map_err(|problem| invalid(format!("{identity}: {problem}")))?;
            entry
                .triggers
                .validate_change(&stored_triggers)
                .map_err(|err| invalid(format!("{identity}: {err}")))?;
            if !entry.is_empty() {
                entries.insert(identity.clone(), entry);
            }
        }
        if entries.len() > Self::MAX_SCRIPTS {
            return Err(invalid(format!(
                "it would have more than {} scripts",
                Self::MAX_SCRIPTS
            )));
        }

        if entries.is_empty() {
            return match fs::remove_file(&self.file) {
                Ok(()) => Ok(()),
                Err(err) if err.kind() == io::ErrorKind::NotFound => Ok(()),
                Err(err) => Err(ScriptSettingsError::Io {
                    path: self.file.clone(),
                    source: err,
                }),
            };
        }
        let text = Self::render(&entries).map_err(|err| invalid(err.to_string()))?;
        if text.len() as u64 > Self::MAX_FILE_BYTES {
            return Err(invalid(format!(
                "it would be larger than {} KiB",
                Self::MAX_FILE_BYTES / 1024
            )));
        }
        AtomicWriter::write(&self.file, text.as_bytes())?;
        Ok(())
    }

    /// Replaces the triggers of `identity`; the other choices stay. Only library and built-in
    /// scripts take triggers: a script file outside the library has no stable place to run from.
    pub fn set_triggers(
        &self,
        identity: &ScriptIdentity,
        triggers: ScriptTriggers,
    ) -> Result<(), ScriptSettingsError> {
        if identity.is_file() && !triggers.is_empty() {
            return Err(ScriptSettingsError::Invalid {
                path: self.file.clone(),
                message: "only library and built-in scripts take triggers".to_owned(),
            });
        }
        self.update(identity, |entry| entry.triggers = triggers)
    }

    fn render(entries: &BTreeMap<ScriptIdentity, ScriptEntry>) -> Result<String, toml::ser::Error> {
        #[derive(Serialize)]
        struct Saved<'a> {
            version: u32,
            script: Vec<SavedScript<'a>>,
        }
        #[derive(Serialize)]
        struct SavedScript<'a> {
            id: &'a ScriptIdentity,
            #[serde(flatten)]
            entry: &'a ScriptEntry,
        }
        let saved = Saved {
            version: Self::VERSION,
            script: entries
                .iter()
                .map(|(id, entry)| SavedScript { id, entry })
                .collect(),
        };
        toml::to_string(&saved)
    }

    fn read(&self) -> Result<BTreeMap<ScriptIdentity, ScriptEntry>, SettingsProblem> {
        let file = match fs::File::open(&self.file) {
            Ok(file) => file,
            Err(err) if err.kind() == io::ErrorKind::NotFound => return Ok(BTreeMap::new()),
            Err(err) => return Err(SettingsProblem::Read(err.to_string())),
        };
        let mut text = String::new();
        match file
            .take(Self::MAX_FILE_BYTES + 1)
            .read_to_string(&mut text)
        {
            Ok(len) if len as u64 > Self::MAX_FILE_BYTES => {
                Err(SettingsProblem::TooLarge(Self::MAX_FILE_BYTES / 1024))
            }
            Ok(_) => Self::parse(&text),
            Err(err) if err.kind() == io::ErrorKind::InvalidData => Err(SettingsProblem::NotUtf8),
            Err(err) => Err(SettingsProblem::Read(err.to_string())),
        }
    }

    fn parse(text: &str) -> Result<BTreeMap<ScriptIdentity, ScriptEntry>, SettingsProblem> {
        #[derive(Deserialize)]
        #[serde(deny_unknown_fields)]
        struct File {
            version: u32,
            #[serde(default)]
            script: Vec<toml::Table>,
        }

        let file: File =
            toml::from_str(text).map_err(|err| SettingsProblem::Toml(err.message().to_owned()))?;
        if file.version != Self::VERSION {
            return Err(SettingsProblem::Version {
                found: file.version,
                expected: Self::VERSION,
            });
        }
        if file.script.len() > Self::MAX_SCRIPTS {
            return Err(SettingsProblem::TooManyScripts(Self::MAX_SCRIPTS));
        }
        let mut entries = BTreeMap::new();
        for (index, table) in file.script.into_iter().enumerate() {
            let at = |problem: ScriptTableProblem| SettingsProblem::Script {
                index: index + 1,
                problem,
            };
            let (id, entry) = Self::parse_script(table).map_err(at)?;
            if entries.insert(id.clone(), entry).is_some() {
                return Err(at(ScriptTableProblem::Duplicate(id)));
            }
        }
        Ok(entries)
    }

    fn parse_script(
        mut table: toml::Table,
    ) -> Result<(ScriptIdentity, ScriptEntry), ScriptTableProblem> {
        let id = match table.remove("id") {
            Some(toml::Value::String(id)) => ScriptIdentity::parse(&id)
                .map_err(|err| ScriptTableProblem::Identity(err.to_string()))?,
            Some(_) => return Err(ScriptTableProblem::IdNotString),
            None => return Err(ScriptTableProblem::NoId),
        };
        // Read apart from the entry: deserializing from a value turns datetimes into text
        let triggers = match table.remove("trigger") {
            Some(toml::Value::Array(values)) => values,
            Some(other) => {
                table.insert("trigger".to_owned(), other);
                Vec::new()
            }
            None => Vec::new(),
        };
        let mut entry: ScriptEntry = toml::Value::Table(table)
            .try_into()
            .map_err(|err: toml::de::Error| ScriptTableProblem::Toml(err.message().to_owned()))?;
        if !triggers.is_empty() {
            entry.triggers = ScriptTriggers::from_values(triggers);
        }
        entry.check()?;
        Ok((id, entry))
    }
}

/// The settings file as read once, to look up any number of scripts.
#[derive(Clone, Debug)]
pub struct LoadedSettings {
    entries: Result<BTreeMap<ScriptIdentity, ScriptEntry>, LoadFailure>,
}

/// A settings problem with its text, which [`LoadedSettings`] lends out as `&str`.
#[derive(Clone, Debug)]
struct LoadFailure {
    problem: SettingsProblem,
    text: String,
}

impl From<SettingsProblem> for LoadFailure {
    fn from(problem: SettingsProblem) -> Self {
        Self {
            text: problem.to_string(),
            problem,
        }
    }
}

impl Default for LoadedSettings {
    /// No settings file.
    fn default() -> Self {
        Self {
            entries: Ok(BTreeMap::new()),
        }
    }
}

impl LoadedSettings {
    /// Why the file is ignored, when it is invalid.
    pub fn problem(&self) -> Option<&str> {
        self.entries
            .as_ref()
            .err()
            .map(|failure| failure.text.as_str())
    }

    /// The typed form of [`Self::problem`].
    pub fn settings_problem(&self) -> Option<&SettingsProblem> {
        self.entries.as_ref().err().map(|failure| &failure.problem)
    }

    /// Every script with choices, or why the file is ignored.
    pub fn entries(&self) -> Result<&BTreeMap<ScriptIdentity, ScriptEntry>, &str> {
        self.entries
            .as_ref()
            .map_err(|failure| failure.text.as_str())
    }

    /// The triggers of `identity`; none when there are none or the file is invalid.
    pub fn triggers(&self, identity: &ScriptIdentity) -> ScriptTriggers {
        self.for_script(identity).triggers
    }

    /// Every library or built-in script with at least one enabled trigger, in identity order.
    pub fn all_triggered(&self) -> impl Iterator<Item = (&ScriptIdentity, &ScriptTriggers)> {
        self.entries
            .iter()
            .flat_map(|entries| entries.iter())
            .filter(|(identity, entry)| !identity.is_file() && entry.triggers.has_enabled())
            .map(|(identity, entry)| (identity, &entry.triggers))
    }

    /// Every library or built-in script with any trigger, switched on or off, in identity order.
    pub fn all_configured_triggers(
        &self,
    ) -> impl Iterator<Item = (&ScriptIdentity, &ScriptTriggers)> {
        self.entries
            .iter()
            .flat_map(|entries| entries.iter())
            .filter(|(identity, entry)| !identity.is_file() && !entry.triggers.is_empty())
            .map(|(identity, entry)| (identity, &entry.triggers))
    }

    /// The choices for `identity`; empty when there are none or the file is invalid.
    pub fn for_script(&self, identity: &ScriptIdentity) -> ScriptEntry {
        self.entries
            .as_ref()
            .ok()
            .and_then(|entries| entries.get(identity))
            .cloned()
            .unwrap_or_default()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::model::{TriggerKind, TriggerSpec};

    struct Lab {
        dir: tempfile::TempDir,
    }

    impl Lab {
        fn new() -> Self {
            Self {
                dir: tempfile::tempdir().expect("dir"),
            }
        }

        fn settings(&self) -> ScriptSettings {
            ScriptSettings::in_config_dir(self.dir.path())
        }

        fn write(&self, text: &str) {
            fs::write(self.settings().file(), text).expect("write");
        }

        fn text(&self) -> String {
            fs::read_to_string(self.settings().file()).expect("read")
        }
    }

    fn id(text: &str) -> ScriptIdentity {
        ScriptIdentity::parse(text).expect("identity")
    }

    fn secret(text: &str) -> ScriptSecretName {
        ScriptSecretName::parse(text).expect("secret name")
    }

    fn with_default(name: &str, value: DefaultValue) -> ParamOverride {
        ParamOverride {
            name: name.into(),
            default: Some(value),
            secret: None,
            vault: None,
        }
    }

    fn full_entry() -> ScriptEntry {
        ScriptEntry {
            ask: Some(AskSetting::Always),
            result_window: Some(ScriptResultWindow::Auto),
            parameters: vec![
                with_default("folder", DefaultValue::Text("/srv".into())),
                ParamOverride {
                    name: "token".into(),
                    default: None,
                    secret: Some(secret("netbox-token")),
                    vault: None,
                },
                with_default("count", DefaultValue::Integer(3)),
                with_default("ratio", DefaultValue::Float(0.5)),
                with_default("dry", DefaultValue::Bool(true)),
                with_default("tags", DefaultValue::List(vec!["a".into(), "b".into()])),
            ],
            triggers: ScriptTriggers::new(vec![
                TriggerSpec::new(TriggerKind::FirstUnlockOfDay),
                TriggerSpec::new(TriggerKind::OnVaultLock),
            ]),
            scopes: Vec::new(),
        }
    }

    const SESSION: &str = "1b4e28ba-2fa1-11d2-883f-0016d3cca427";
    const PROFILE: &str = "6f9619ff-8b86-d011-b42d-00c04fc964ff";

    fn session(text: &str) -> SessionId {
        SessionId(uuid::Uuid::parse_str(text).expect("uuid"))
    }

    fn profile(text: &str) -> ProtocolProfileId {
        ProtocolProfileId(uuid::Uuid::parse_str(text).expect("uuid"))
    }

    fn text(value: &str) -> DefaultValue {
        DefaultValue::Text(value.into())
    }

    /// The script's own default for `folder` and `mode`, a profile default for `folder` and
    /// `mode` and a session default for `folder` only.
    fn scoped_entry() -> ScriptEntry {
        let mut entry = ScriptEntry {
            parameters: vec![
                with_default("folder", text("/srv")),
                with_default("mode", text("safe")),
                with_default("depth", DefaultValue::Integer(2)),
                ParamOverride {
                    name: "token".into(),
                    default: None,
                    secret: Some(secret("netbox-token")),
                    vault: None,
                },
            ],
            ..ScriptEntry::default()
        };
        entry
            .scope_mut(ScopeTarget::Profile(profile(PROFILE)))
            .parameters = vec![
            with_default("folder", text("/srv/profile")),
            with_default("mode", text("fast")),
        ];
        entry
            .scope_mut(ScopeTarget::Session(session(SESSION)))
            .parameters = vec![with_default("folder", text("/srv/session"))];
        entry
    }

    fn set(entry: ScriptEntry) -> impl FnOnce(&mut ScriptEntry) {
        move |slot| *slot = entry
    }

    #[test]
    fn a_saved_entry_loads_back_equal() {
        let lab = Lab::new();
        let script = id("network/backup.lua");
        lab.settings()
            .update(&script, set(full_entry()))
            .expect("save");

        let loaded = lab.settings().load();
        assert_eq!(loaded.problem(), None);
        assert_eq!(loaded.for_script(&script), full_entry());
        assert_eq!(
            loaded.for_script(&id("network/other.lua")),
            ScriptEntry::default()
        );
        assert!(lab.text().starts_with("version = 1\n"), "{}", lab.text());
    }

    #[test]
    fn an_entry_that_chooses_nothing_is_removed_and_the_last_removal_deletes_the_file() {
        let lab = Lab::new();
        let (a, b) = (id("a.lua"), id("b.lua"));
        lab.settings().update(&a, set(full_entry())).expect("a");
        lab.settings()
            .update(&b, |entry| entry.ask = Some(AskSetting::Never))
            .expect("b");

        lab.settings()
            .update(&a, |entry| *entry = ScriptEntry::default())
            .expect("clear a");
        let loaded = lab.settings().load();
        assert!(loaded.for_script(&a).is_empty());
        assert_eq!(loaded.for_script(&b).ask, Some(AskSetting::Never));

        // A parameter row that chooses nothing is not kept either.
        lab.settings()
            .update(&b, |entry| {
                entry.ask = None;
                entry.parameter_mut("x");
            })
            .expect("clear b");
        assert!(!lab.settings().file().exists());
    }

    #[test]
    fn updates_of_different_scripts_both_persist() {
        let lab = Lab::new();
        let (a, b) = (id("a.lua"), id("builtin:sysadmin/b.lua"));
        lab.settings()
            .update(&a, |entry| entry.ask = Some(AskSetting::Always))
            .expect("a");
        lab.settings()
            .update(&b, |entry| {
                entry.result_window = Some(ScriptResultWindow::Never);
            })
            .expect("b");

        let loaded = lab.settings().load();
        assert_eq!(loaded.for_script(&a).ask, Some(AskSetting::Always));
        assert_eq!(
            loaded.for_script(&b).result_window,
            Some(ScriptResultWindow::Never)
        );
    }

    #[test]
    fn update_many_changes_every_script_in_one_write_and_prunes_what_chose_nothing() {
        let lab = Lab::new();
        let (a, b, c) = (id("a.lua"), id("b.lua"), id("c.lua"));
        lab.settings().update(&a, set(full_entry())).expect("a");
        lab.settings()
            .update(&b, |entry| entry.ask = Some(AskSetting::Never))
            .expect("b");
        let mut seen = Vec::new();
        lab.settings()
            .update_many(&[a.clone(), b.clone(), c.clone()], |identity, entry| {
                seen.push(identity.clone());
                entry.ask = None;
                Ok(())
            })
            .expect("many");
        assert_eq!(seen, [a.clone(), b.clone(), c.clone()]);

        let loaded = lab.settings().load();
        assert_eq!(loaded.for_script(&a).ask, None);
        assert_eq!(
            loaded.for_script(&a).parameters,
            full_entry().parameters,
            "what the change leaves alone stays"
        );
        assert!(!lab.text().contains("b.lua"), "b chose nothing any more");
        assert!(!lab.text().contains("c.lua"), "c never chose anything");
    }

    #[test]
    fn update_many_creates_an_entry_only_for_a_script_the_change_gives_a_choice() {
        let lab = Lab::new();
        let (a, b) = (id("a.lua"), id("b.lua"));
        lab.settings()
            .update_many(&[a.clone(), b.clone()], |identity, entry| {
                if *identity == a {
                    entry.result_window = Some(ScriptResultWindow::Never);
                }
                Ok(())
            })
            .expect("many");

        let loaded = lab.settings().load();
        assert_eq!(
            loaded.for_script(&a).result_window,
            Some(ScriptResultWindow::Never)
        );
        assert!(!lab.text().contains("b.lua"));
    }

    #[test]
    fn an_error_for_one_script_writes_nothing_for_any() {
        let lab = Lab::new();
        let (a, b) = (id("a.lua"), id("b.lua"));
        lab.settings()
            .update(&a, |entry| entry.ask = Some(AskSetting::Always))
            .expect("a");
        let before = lab.text();

        let refused = lab
            .settings()
            .update_many(&[a.clone(), b.clone()], |identity, entry| {
                if *identity == b {
                    return Err(ChangeRefused("b refuses".to_owned()));
                }
                entry.ask = Some(AskSetting::Never);
                Ok(())
            });
        assert!(matches!(refused, Err(ScriptSettingsError::Invalid { .. })));
        assert!(
            refused
                .expect_err("refused")
                .to_string()
                .contains("b refuses")
        );
        assert_eq!(lab.text(), before);

        let too_many = lab
            .settings()
            .update_many(&[a.clone(), b], |identity, entry| {
                if *identity == a {
                    entry.parameters = (0..=ScriptSettings::MAX_PARAMS_PER_SCRIPT)
                        .map(|n| with_default(&format!("p{n}"), DefaultValue::Bool(true)))
                        .collect();
                }
                Ok(())
            });
        assert!(matches!(too_many, Err(ScriptSettingsError::Invalid { .. })));
        assert_eq!(
            lab.text(),
            before,
            "a limit breach in one entry writes nothing"
        );
    }

    #[test]
    fn update_many_refuses_an_invalid_file_like_update() {
        let lab = Lab::new();
        lab.write("version = 1\nnot toml");
        let result = lab.settings().update_many(&[id("a.lua")], |_, entry| {
            entry.ask = Some(AskSetting::Always);
            Ok(())
        });
        assert!(matches!(result, Err(ScriptSettingsError::Invalid { .. })));
        assert_eq!(lab.text(), "version = 1\nnot toml");
    }

    #[test]
    fn concurrent_updates_do_not_lose_each_other() {
        let lab = Lab::new();
        let handles: Vec<_> = (0..8)
            .map(|n| {
                let settings = lab.settings();
                std::thread::spawn(move || {
                    settings
                        .update(&id(&format!("s{n}.lua")), |entry| {
                            entry.ask = Some(AskSetting::Always);
                        })
                        .expect("update");
                })
            })
            .collect();
        for handle in handles {
            handle.join().expect("thread");
        }
        let loaded = lab.settings().load();
        for n in 0..8 {
            assert_eq!(
                loaded.for_script(&id(&format!("s{n}.lua"))).ask,
                Some(AskSetting::Always),
                "s{n}"
            );
        }
    }

    #[test]
    fn a_file_without_optional_keys_loads() {
        let lab = Lab::new();
        lab.write("version = 1\n[[script]]\nid = \"a.lua\"\n[[script.parameter]]\nname = \"x\"\n");
        let loaded = lab.settings().load();
        assert_eq!(loaded.problem(), None);
        assert!(loaded.for_script(&id("a.lua")).is_empty());

        lab.write("version = 1\n");
        assert_eq!(lab.settings().load().problem(), None);
    }

    #[test]
    fn a_broken_file_is_ignored_whole() {
        let broken = [
            (
                "unknown key",
                "version = 1\n[[script]]\nid = \"a.lua\"\nask = \"always\"\nfuture = 1\n",
            ),
            (
                "unknown top key",
                "version = 1\nextra = 1\n[[script]]\nid = \"a.lua\"\n",
            ),
            (
                "unknown parameter key",
                "version = 1\n[[script]]\nid = \"a.lua\"\n[[script.parameter]]\nname = \"x\"\nwhat = 1\n",
            ),
            (
                "bad identity",
                "version = 1\n[[script]]\nid = \"../a.lua\"\n",
            ),
            ("no identity", "version = 1\n[[script]]\nask = \"never\"\n"),
            (
                "duplicate id",
                "version = 1\n[[script]]\nid = \"a.lua\"\n[[script]]\nid = \"a.lua\"\n",
            ),
            (
                "bad secret name",
                "version = 1\n[[script]]\nid = \"a.lua\"\n[[script.parameter]]\nname = \"x\"\nsecret = \"Bad Name\"\n",
            ),
            (
                "duplicate parameter",
                "version = 1\n[[script]]\nid = \"a.lua\"\n[[script.parameter]]\nname = \"x\"\ndefault = 1\n[[script.parameter]]\nname = \"x\"\ndefault = 2\n",
            ),
            (
                "bad ask",
                "version = 1\n[[script]]\nid = \"a.lua\"\nask = \"sometimes\"\n",
            ),
            ("other version", "version = 2\n"),
            (
                "no version",
                "[[script]]\nid = \"a.lua\"\nask = \"never\"\n",
            ),
            ("not toml", "this is not toml ["),
        ];
        for (what, text) in broken {
            let lab = Lab::new();
            lab.write(text);
            let loaded = lab.settings().load();
            assert!(loaded.problem().is_some(), "{what}");
            assert!(loaded.for_script(&id("a.lua")).is_empty(), "{what}");
        }
    }

    #[test]
    fn limits_reject_the_file() {
        let lab = Lab::new();
        let scripts: String = (0..=ScriptSettings::MAX_SCRIPTS)
            .map(|n| format!("[[script]]\nid = \"s{n}.lua\"\nask = \"never\"\n"))
            .collect();
        lab.write(&format!("version = 1\n{scripts}"));
        assert!(
            lab.settings()
                .load()
                .problem()
                .is_some_and(|p| p.contains("more than"))
        );

        let lab = Lab::new();
        lab.write(&format!(
            "version = 1\n# {}\n",
            "x".repeat(ScriptSettings::MAX_FILE_BYTES as usize)
        ));
        assert!(
            lab.settings()
                .load()
                .problem()
                .is_some_and(|p| p.contains("larger"))
        );

        let lab = Lab::new();
        let params: String = (0..=ScriptSettings::MAX_PARAMS_PER_SCRIPT)
            .map(|n| format!("[[script.parameter]]\nname = \"p{n}\"\ndefault = 1\n"))
            .collect();
        lab.write(&format!(
            "version = 1\n[[script]]\nid = \"a.lua\"\n{params}"
        ));
        assert!(lab.settings().load().problem().is_some());

        let lab = Lab::new();
        lab.write(&format!(
            "version = 1\n[[script]]\nid = \"a.lua\"\n[[script.parameter]]\nname = \"x\"\ndefault = \"{}\"\n",
            "y".repeat(ScriptSettings::MAX_ANSWER_BYTES + 1)
        ));
        assert!(lab.settings().load().problem().is_some());
    }

    #[test]
    fn a_refused_update_leaves_the_file_as_it_was() {
        let lab = Lab::new();
        let script = id("a.lua");
        lab.settings()
            .update(&script, set(full_entry()))
            .expect("save");
        let before = lab.text();

        let too_long = lab.settings().update(&script, |entry| {
            entry.parameter_mut("folder").default = Some(DefaultValue::Text(
                "x".repeat(ScriptSettings::MAX_ANSWER_BYTES + 1),
            ));
        });
        assert!(matches!(too_long, Err(ScriptSettingsError::Invalid { .. })));
        let not_finite = lab.settings().update(&script, |entry| {
            entry.parameter_mut("ratio").default = Some(DefaultValue::Float(f64::NAN));
        });
        assert!(matches!(
            not_finite,
            Err(ScriptSettingsError::Invalid { .. })
        ));
        assert_eq!(lab.text(), before);
        assert_eq!(lab.settings().load().for_script(&script), full_entry());
    }

    #[test]
    fn an_invalid_file_is_never_rewritten() {
        let lab = Lab::new();
        let text = "version = 1\n[[script]]\nid = \"a.lua\"\nfuture = true\n";
        lab.write(text);
        let result = lab
            .settings()
            .update(&id("b.lua"), |entry| entry.ask = Some(AskSetting::Never));
        assert!(matches!(result, Err(ScriptSettingsError::Invalid { .. })));
        assert_eq!(lab.text(), text);
    }

    #[test]
    fn the_stamp_differs_once_the_file_exists() {
        let lab = Lab::new();
        let missing = lab.settings().stamp();
        assert_eq!(missing, SettingsStamp::default());
        lab.settings()
            .update(&id("a.lua"), |entry| entry.ask = Some(AskSetting::Always))
            .expect("save");
        assert_ne!(lab.settings().stamp(), missing);
    }

    #[test]
    fn a_file_written_before_triggers_loads_with_none() {
        let lab = Lab::new();
        lab.write("version = 1\n[[script]]\nid = \"a.lua\"\nask = \"never\"\n");
        let loaded = lab.settings().load();
        assert_eq!(loaded.problem(), None);
        assert!(loaded.triggers(&id("a.lua")).is_empty());
        assert_eq!(loaded.all_triggered().count(), 0);

        // A script without triggers writes no trigger key.
        lab.settings()
            .update(&id("a.lua"), |entry| entry.ask = Some(AskSetting::Always))
            .expect("save");
        assert!(!lab.text().contains("trigger"), "{}", lab.text());
    }

    #[test]
    fn an_unknown_trigger_kind_keeps_the_parameter_defaults() {
        let lab = Lab::new();
        lab.write(
            "version = 1\n[[script]]\nid = \"a.lua\"\n\
             [[script.parameter]]\nname = \"folder\"\ndefault = \"/srv\"\n\
             [[script.trigger]]\nkind = \"on_full_moon\"\n\
             [[script.trigger]]\nkind = \"every_unlock\"\n",
        );
        let loaded = lab.settings().load();
        assert_eq!(loaded.problem(), None);
        let entry = loaded.for_script(&id("a.lua"));
        assert_eq!(
            entry.parameter("folder").and_then(|p| p.default.clone()),
            Some(DefaultValue::Text("/srv".into()))
        );
        assert_eq!(entry.triggers.specs().len(), 1);
    }

    #[test]
    fn a_cron_schedule_that_cannot_be_read_can_be_switched_and_removed_but_not_changed() {
        const UNREADABLE: &str = "cron = \"0 0 5, * *\"";
        let lab = Lab::new();
        lab.write(&format!(
            "version = 1\n[[script]]\nid = \"a.lua\"\n\
             [[script.trigger]]\nkind = \"cron\"\n{UNREADABLE}\n\
             [[script.trigger]]\nkind = \"every_unlock\"\n"
        ));
        let (script, other) = (id("a.lua"), id("b.lua"));
        let stored = lab.settings().load().triggers(&script);
        assert_eq!(stored.specs().len(), 2);

        for saved in [&other, &script] {
            lab.settings()
                .update(saved, |entry| entry.ask = Some(AskSetting::Never))
                .expect("save");
            assert!(lab.text().contains(UNREADABLE), "{}", lab.text());
            assert_eq!(lab.settings().load().triggers(&script), stored);
        }

        let set = |specs: Vec<TriggerSpec>| {
            lab.settings()
                .set_triggers(&script, ScriptTriggers::new(specs))
        };
        let switched = |enabled: bool| -> Vec<TriggerSpec> {
            let specs = stored.specs().iter().cloned();
            specs.map(|spec| TriggerSpec { enabled, ..spec }).collect()
        };
        for enabled in [false, true] {
            set(switched(enabled)).expect("switch");
            assert!(lab.text().contains(UNREADABLE), "{}", lab.text());
            assert_eq!(
                lab.settings().load().triggers(&script).specs(),
                switched(enabled)
            );
        }
        set(stored.specs()[..1].to_vec()).expect("remove the other trigger");
        assert!(lab.text().contains(UNREADABLE), "{}", lab.text());
        assert!(!lab.text().contains("every_unlock"), "{}", lab.text());

        let before = lab.text();
        let cron = stored.specs()[0].clone();
        for refused in [
            vec![TriggerSpec {
                cron: "0 0 6, * *".to_owned(),
                ..cron.clone()
            }],
            vec![cron.clone(), TriggerSpec::new(TriggerKind::AppStart)],
            vec![cron.clone(), cron.clone()],
            vec![TriggerSpec {
                after_secs: cron.after_secs + 1,
                ..cron.clone()
            }],
            vec![TriggerSpec {
                jitter_secs: 5,
                ..cron.clone()
            }],
        ] {
            let result = set(refused.clone());
            assert!(
                matches!(result, Err(ScriptSettingsError::Invalid { .. })),
                "{refused:?}"
            );
            assert_eq!(lab.text(), before);
        }

        set(Vec::new()).expect("remove");
        assert!(lab.settings().load().triggers(&script).is_empty());
    }

    /// The `[[script.trigger]]` values of `script` in the file that are not `every_unlock`.
    fn kept_tables(lab: &Lab, script: &str) -> Vec<toml::Value> {
        let file: toml::Table = toml::from_str(&lab.text()).expect("toml");
        let entry = file["script"]
            .as_array()
            .expect("scripts")
            .iter()
            .find(|entry| entry["id"].as_str() == Some(script))
            .expect("entry");
        let mut tables = entry["trigger"].as_array().expect("triggers").clone();
        tables.retain(|table| table.get("kind").and_then(|k| k.as_str()) != Some("every_unlock"));
        tables
    }

    #[test]
    fn triggers_that_cannot_be_read_keep_their_keys_and_values_through_saves() {
        const TABLES: [&str; 3] = [
            "kind = \"on_full_moon\", phase = 3, since = 2026-01-02T03:04:05Z, \
             moon = { names = [\"blue\"], next = { at = 1979-05-27 } }",
            "kind = \"daily_at\", time = \"25:00\"",
            "kind = \"every\", minutes = 30, extra = true",
        ];
        let headers: String = TABLES
            .iter()
            .map(|table| format!("[[script.trigger]]\n{}\n", table_lines(table)))
            .collect();
        // A value that is not a table can only stand in an inline array
        let inline = format!(
            "trigger = [{{ kind = \"every_unlock\" }}, {{ {} }}, 7]\n",
            TABLES.join(" }, { ")
        );
        for triggers in [headers, inline] {
            let lab = Lab::new();
            lab.write(&format!(
                "version = 1\n[[script]]\nid = \"a.lua\"\n{triggers}"
            ));
            let before = kept_tables(&lab, "a.lua");
            assert!(before.len() >= TABLES.len(), "{before:?}");

            for saved in ["b.lua", "a.lua", "a.lua"] {
                lab.settings()
                    .update(&id(saved), |entry| entry.ask = Some(AskSetting::Never))
                    .expect("save");
                assert_eq!(kept_tables(&lab, "a.lua"), before, "{}", lab.text());
            }
            let loaded = lab.settings().load();
            assert_eq!(loaded.problem(), None);
            assert_eq!(loaded.triggers(&id("a.lua")).unread_count(), before.len());
        }
    }

    /// The pairs of an inline table, one per line.
    fn table_lines(table: &str) -> String {
        let value: toml::Table = toml::from_str(&format!("t = {{ {table} }}")).expect("table");
        let pairs = value["t"].as_table().expect("table").iter();
        pairs
            .map(|(key, value)| format!("{key} = {value}\n"))
            .collect()
    }

    #[test]
    fn a_script_with_only_a_kept_trigger_stays_and_never_runs() {
        let lab = Lab::new();
        let script = id("a.lua");
        lab.write(
            "version = 1\n[[script]]\nid = \"a.lua\"\n[[script.trigger]]\nkind = \"later\"\n",
        );
        for ask in [Some(AskSetting::Never), None] {
            lab.settings()
                .update(&script, |entry| entry.ask = ask)
                .expect("save");
            assert!(lab.text().contains("kind = \"later\""), "{}", lab.text());
        }
        let loaded = lab.settings().load();
        assert_eq!(loaded.triggers(&script).unread_count(), 1);
        assert_eq!(loaded.all_triggered().count(), 0);
    }

    #[test]
    fn set_triggers_keeps_other_choices_and_the_entry_while_triggers_remain() {
        let lab = Lab::new();
        let script = id("a.lua");
        let triggers = ScriptTriggers::new(vec![TriggerSpec::new(TriggerKind::OnVaultLock)]);
        lab.settings()
            .set_triggers(&script, triggers.clone())
            .expect("set");
        lab.settings()
            .update(&script, |entry| entry.ask = Some(AskSetting::Never))
            .expect("ask");
        // Clearing every other choice keeps the record because triggers remain.
        lab.settings()
            .update(&script, |entry| {
                entry.ask = None;
                entry.parameter_mut("x");
            })
            .expect("clear");
        let loaded = lab.settings().load();
        assert_eq!(loaded.triggers(&script), triggers);
        assert!(
            lab.text().contains("kind = \"on_vault_lock\""),
            "{}",
            lab.text()
        );
        assert_eq!(loaded.all_triggered().count(), 1);

        lab.settings()
            .set_triggers(&script, ScriptTriggers::default())
            .expect("clear triggers");
        assert!(!lab.settings().file().exists());
    }

    #[test]
    fn set_triggers_refuses_bad_triggers_and_file_scripts() {
        let lab = Lab::new();
        let twice = ScriptTriggers::new(vec![
            TriggerSpec::new(TriggerKind::AppStart),
            TriggerSpec::new(TriggerKind::AppStart),
        ]);
        let result = lab.settings().set_triggers(&id("a.lua"), twice);
        assert!(matches!(result, Err(ScriptSettingsError::Invalid { .. })));

        let one = ScriptTriggers::new(vec![TriggerSpec::new(TriggerKind::AppStart)]);
        let file = id("file:C:/scripts/a.lua");
        let result = lab.settings().set_triggers(&file, one);
        assert!(matches!(result, Err(ScriptSettingsError::Invalid { .. })));
        assert!(!lab.settings().file().exists());
    }

    #[test]
    fn all_triggered_lists_only_scripts_with_an_enabled_trigger() {
        let lab = Lab::new();
        let mut off = TriggerSpec::new(TriggerKind::EveryUnlock);
        off.enabled = false;
        lab.settings()
            .set_triggers(&id("off.lua"), ScriptTriggers::new(vec![off]))
            .expect("off");
        lab.settings()
            .set_triggers(
                &id("builtin:on.lua"),
                ScriptTriggers::new(vec![TriggerSpec::new(TriggerKind::EveryUnlock)]),
            )
            .expect("on");
        let loaded = lab.settings().load();
        let listed: Vec<_> = loaded.all_triggered().map(|(i, _)| i.to_string()).collect();
        assert_eq!(listed, ["builtin:on.lua"]);
    }

    #[test]
    fn a_file_written_before_scopes_loads_unchanged_and_saves_no_scope() {
        let lab = Lab::new();
        let old = "version = 1\n\n[[script]]\nid = \"a.lua\"\nask = \"always\"\n\n\
                   [[script.parameter]]\nname = \"folder\"\ndefault = \"/srv\"\n\n\
                   [[script.trigger]]\nkind = \"app_start\"\n";
        lab.write(old);
        let loaded = lab.settings().load();
        assert_eq!(loaded.problem(), None);
        let entry = loaded.for_script(&id("a.lua"));
        assert!(entry.scopes.is_empty());
        assert_eq!(
            entry.parameter("folder").and_then(|p| p.default.clone()),
            Some(text("/srv"))
        );

        lab.settings()
            .update(&id("a.lua"), |entry| entry.ask = Some(AskSetting::Never))
            .expect("save");
        assert!(!lab.text().contains("scope"), "{}", lab.text());
        assert_eq!(
            lab.text(),
            old.replace("\"always\"", "\"never\""),
            "a file without scopes is written as before"
        );
    }

    #[test]
    fn scoped_defaults_round_trip() {
        let lab = Lab::new();
        let script = id("network/backup.lua");
        lab.settings()
            .update(&script, set(scoped_entry()))
            .expect("save");
        let saved = lab.text();
        assert!(saved.contains("[[script.scope]]"), "{saved}");
        assert!(
            saved.contains(&format!("session = \"{SESSION}\"")),
            "{saved}"
        );
        assert!(
            saved.contains(&format!("profile = \"{PROFILE}\"")),
            "{saved}"
        );
        assert!(saved.contains("[[script.scope.parameter]]"), "{saved}");

        let loaded = lab.settings().load();
        assert_eq!(loaded.problem(), None);
        assert_eq!(loaded.for_script(&script), scoped_entry());

        lab.write(&format!(
            "version = 1\n[[script]]\nid = \"a.lua\"\n\
             [[script.scope]]\nprofile = \"{PROFILE}\"\n\
             [[script.scope.parameter]]\nname = \"depth\"\ndefault = 3\n"
        ));
        let entry = lab.settings().load().for_script(&id("a.lua"));
        assert_eq!(
            entry.scope(ScopeTarget::Profile(profile(PROFILE))),
            Some(&ScriptScope {
                target: ScopeTarget::Profile(profile(PROFILE)),
                parameters: vec![with_default("depth", DefaultValue::Integer(3))],
            })
        );
        assert!(!entry.is_empty());
    }

    #[test]
    fn a_bad_scope_makes_the_file_ignored() {
        let scope = |body: &str| {
            format!(
                "version = 1\n[[script]]\nid = \"a.lua\"\nask = \"never\"\n[[script.scope]]\n{body}"
            )
        };
        let parameter = "[[script.scope.parameter]]\nname = \"x\"\n";
        let broken = [
            (
                "scoped secret",
                scope(&format!(
                    "session = \"{SESSION}\"\n{parameter}secret = \"netbox-token\"\n"
                )),
                "secret binding",
            ),
            (
                "both targets",
                scope(&format!(
                    "session = \"{SESSION}\"\nprofile = \"{PROFILE}\"\n"
                )),
                "either",
            ),
            ("no target", scope(parameter), "either"),
            (
                "same target twice",
                scope(&format!(
                    "session = \"{SESSION}\"\n[[script.scope]]\nsession = \"{SESSION}\"\n"
                )),
                "more than one scope",
            ),
            (
                "unknown scope key",
                scope(&format!("session = \"{SESSION}\"\nfolder = 1\n")),
                "unknown field",
            ),
            ("bad id", scope("session = \"not-a-uuid\"\n"), ""),
            (
                "duplicate scoped parameter",
                scope(&format!(
                    "session = \"{SESSION}\"\n{parameter}default = 1\n{parameter}default = 2\n"
                )),
                "more than once",
            ),
            (
                "scoped default too long",
                scope(&format!(
                    "profile = \"{PROFILE}\"\n{parameter}default = \"{}\"\n",
                    "y".repeat(ScriptSettings::MAX_ANSWER_BYTES + 1)
                )),
                "4096",
            ),
        ];
        for (what, file, says) in broken {
            let lab = Lab::new();
            lab.write(&file);
            let loaded = lab.settings().load();
            let problem = loaded.problem().unwrap_or_else(|| panic!("{what}"));
            assert!(problem.contains(says), "{what}: {problem}");
            assert!(loaded.for_script(&id("a.lua")).is_empty(), "{what}");
            let refused = lab
                .settings()
                .update(&id("b.lua"), |entry| entry.ask = Some(AskSetting::Never));
            assert!(
                matches!(refused, Err(ScriptSettingsError::Invalid { .. })),
                "{what}"
            );
            assert_eq!(lab.text(), file, "{what}: the file stays as it was");
        }
    }

    #[test]
    fn a_scoped_secret_is_not_saved() {
        let lab = Lab::new();
        let script = id("a.lua");
        let refused = lab.settings().update(&script, |entry| {
            entry
                .scope_mut(ScopeTarget::Session(session(SESSION)))
                .parameters
                .push(ParamOverride {
                    name: "token".into(),
                    default: None,
                    secret: Some(secret("netbox-token")),
                    vault: None,
                });
        });
        assert!(matches!(refused, Err(ScriptSettingsError::Invalid { .. })));
        assert!(!lab.settings().file().exists());
    }

    #[test]
    fn scopes_that_choose_nothing_are_not_written() {
        let lab = Lab::new();
        let script = id("a.lua");
        lab.settings()
            .update(&script, |entry| {
                entry.ask = Some(AskSetting::Always);
                entry.scope_mut(ScopeTarget::Session(session(SESSION)));
                entry
                    .scope_mut(ScopeTarget::Profile(profile(PROFILE)))
                    .parameters
                    .push(ParamOverride {
                        name: "x".into(),
                        ..ParamOverride::default()
                    });
            })
            .expect("save");
        assert!(!lab.text().contains("scope"), "{}", lab.text());
        assert!(lab.settings().load().for_script(&script).scopes.is_empty());

        lab.settings()
            .update(&script, |entry| {
                entry.ask = None;
                entry.scope_mut(ScopeTarget::Session(session(SESSION)));
            })
            .expect("clear");
        assert!(
            !lab.settings().file().exists(),
            "an entry with only empty scopes is removed"
        );
    }

    #[test]
    fn the_session_default_beats_the_profile_default_which_beats_the_script_default() {
        let entry = scoped_entry();
        let (on_session, on_profile) = (
            ScopeTarget::Session(session(SESSION)),
            ScopeTarget::Profile(profile(PROFILE)),
        );
        let resolved = |scope: RunScope| -> Vec<(String, DefaultValue, Option<ScopeTarget>)> {
            entry
                .overrides_for(&scope)
                .into_iter()
                .map(|(name, found)| (name.to_owned(), found.value.clone(), found.from))
                .collect()
        };

        let both = RunScope {
            session: Some(session(SESSION)),
            profile: Some(profile(PROFILE)),
        };
        assert_eq!(
            resolved(both),
            [
                ("depth".to_owned(), DefaultValue::Integer(2), None),
                ("folder".to_owned(), text("/srv/session"), Some(on_session)),
                ("mode".to_owned(), text("fast"), Some(on_profile)),
            ],
            "the session wins, an unset session value falls to the profile, then the script"
        );

        let profile_only = RunScope {
            session: None,
            profile: Some(profile(PROFILE)),
        };
        assert_eq!(
            resolved(profile_only)[1],
            ("folder".to_owned(), text("/srv/profile"), Some(on_profile))
        );

        let other = RunScope {
            session: Some(SessionId::random()),
            profile: Some(ProtocolProfileId::random()),
        };
        let plain = resolved(RunScope::default());
        assert_eq!(
            resolved(other),
            plain,
            "another session's scopes do not apply"
        );
        assert_eq!(
            plain,
            [
                ("depth".to_owned(), DefaultValue::Integer(2), None),
                ("folder".to_owned(), text("/srv"), None),
                ("mode".to_owned(), text("safe"), None),
            ],
            "a secret binding is no default"
        );

        let layers: Vec<_> = entry.layers(&both).map(|(from, _)| from).collect();
        assert_eq!(layers, [None, Some(on_profile), Some(on_session)]);
    }

    #[test]
    fn retain_scopes_drops_the_scopes_it_is_told_to() {
        let mut entry = scoped_entry();
        let kept = ScopeTarget::Profile(profile(PROFILE));
        entry.retain_scopes(|target| target == kept);
        assert_eq!(entry.scopes.len(), 1);
        assert!(entry.scope(kept).is_some());
        assert_eq!(entry.parameters, scoped_entry().parameters);
    }

    const ENTRY: &str = "0d9c1d6e-4c2a-4b7e-9a61-3f2b8d7c5e10";

    fn vault_file(parameter: &str) -> String {
        format!(
            "version = 1\n[[script]]\nid = \"a.lua\"\n[[script.parameter]]\nname = \"server\"\n{parameter}"
        )
    }

    #[test]
    fn vault_bound_defaults_round_trip_in_the_file() {
        let lab = Lab::new();
        let entry = CredentialRef(uuid::Uuid::parse_str(ENTRY).expect("uuid"));
        let bind = |field: VaultField| {
            move |chosen: &mut ScriptEntry| {
                chosen.parameter_mut("server").vault = Some(VaultRef { entry, field });
            }
        };
        let script = id("a.lua");

        lab.settings()
            .update(&script, bind(VaultField::Host))
            .expect("save");
        let text = lab.text();
        lab.settings()
            .update(&id("b.lua"), bind(VaultField::Custom("Site".into())))
            .expect("save");

        assert!(
            text.contains(&format!(
                "[script.parameter.vault]\nentry = \"{ENTRY}\"\nfield = \"host\"\n"
            )),
            "{text}"
        );
        assert!(lab.text().contains("custom = \"Site\""), "{}", lab.text());
        let loaded = lab.settings().load();
        assert_eq!(
            loaded
                .for_script(&script)
                .parameter("server")
                .and_then(|p| p.vault.clone()),
            Some(VaultRef {
                entry,
                field: VaultField::Host
            })
        );
        assert!(loaded.for_script(&script).binds_vault());
        assert!(!loaded.for_script(&id("c.lua")).binds_vault());
    }

    #[test]
    fn a_password_or_secret_field_cannot_be_loaded() {
        let lab = Lab::new();
        for field in ["\"password\"", "\"secret\"", "{ password = \"x\" }"] {
            lab.write(&vault_file(&format!(
                "vault = {{ entry = \"{ENTRY}\", field = {field} }}\n"
            )));

            let loaded = lab.settings().load();

            let problem = loaded.problem().expect("ignored");
            assert!(problem.contains("unknown variant"), "{field}: {problem}");
        }
    }

    #[test]
    fn a_vault_field_with_a_default_or_a_binding_is_refused_on_load_and_in_update() {
        let lab = Lab::new();
        let vault = format!("vault = {{ entry = \"{ENTRY}\", field = \"username\" }}\n");
        for (other, text) in [
            ("default", format!("default = \"x\"\n{vault}")),
            ("secret", format!("secret = \"netbox-token\"\n{vault}")),
            (
                "empty custom",
                format!("vault = {{ entry = \"{ENTRY}\", field = {{ custom = \" \" }} }}\n"),
            ),
        ] {
            lab.write(&vault_file(&text));
            let problem = lab.settings().load().problem().map(str::to_owned);
            assert!(
                problem.as_deref().is_some_and(
                    |problem| problem.contains("`server`") || problem.contains("server")
                ),
                "{other}: {problem:?}"
            );
        }
        fs::remove_file(lab.settings().file()).expect("remove");

        let entry = CredentialRef(uuid::Uuid::parse_str(ENTRY).expect("uuid"));
        let refused = lab.settings().update(&id("a.lua"), |chosen| {
            let scope = chosen.scope_mut(ScopeTarget::Session(session(SESSION)));
            scope.parameters.push(ParamOverride {
                name: "server".into(),
                default: Some(DefaultValue::Text("x".into())),
                secret: None,
                vault: Some(VaultRef {
                    entry,
                    field: VaultField::Tags,
                }),
            });
        });

        assert!(matches!(refused, Err(ScriptSettingsError::Invalid { .. })));
        assert!(!lab.settings().file().exists(), "nothing written");
    }

    #[test]
    fn a_file_without_vault_fields_is_written_back_unchanged() {
        let lab = Lab::new();
        let text = vault_file("default = \"/srv\"\n");
        lab.write(&text);
        let script = id("a.lua");
        let entry = lab.settings().load().for_script(&script);

        lab.settings()
            .update(&script, |chosen| *chosen = entry.clone())
            .expect("save");

        assert!(!lab.text().contains("vault"), "{}", lab.text());
        assert_eq!(lab.settings().load().for_script(&script), entry);
    }

    #[test]
    fn problems_read_as_their_messages() {
        let target = ScopeTarget::Session(SessionId::random());
        let cases = [
            (
                EntryProblem::ScopeTarget.to_string(),
                "a scope names either a `session` or a `profile`".to_owned(),
            ),
            (
                EntryProblem::TooManyScopes(3).to_string(),
                "it has more than 3 scopes".to_owned(),
            ),
            (
                EntryProblem::ParameterName.to_string(),
                "a parameter name is not [A-Za-z_][A-Za-z0-9_-]{0,63}".to_owned(),
            ),
            (
                EntryProblem::DuplicateParameter("a".to_owned()).to_string(),
                "`a` is listed more than once".to_owned(),
            ),
            (
                EntryProblem::DefaultValue {
                    name: "a".to_owned(),
                    problem: "is not a finite number",
                }
                .to_string(),
                "the default of `a` is not a finite number".to_owned(),
            ),
            (
                EntryProblem::InScope {
                    target,
                    source: Box::new(EntryProblem::TooManyParameters(2)),
                }
                .to_string(),
                format!("the scope of the {target}: it has more than 2 parameters"),
            ),
            (
                SettingsProblem::NotUtf8.to_string(),
                "it is not UTF-8 text".to_owned(),
            ),
            (
                SettingsProblem::TooLarge(256).to_string(),
                "it is larger than 256 KiB".to_owned(),
            ),
            (
                SettingsProblem::Version {
                    found: 2,
                    expected: 1,
                }
                .to_string(),
                "`version = 2` is not supported (expected 1)".to_owned(),
            ),
            (
                SettingsProblem::Script {
                    index: 2,
                    problem: ScriptTableProblem::NoId,
                }
                .to_string(),
                "script 2: it has no `id`".to_owned(),
            ),
        ];
        for (actual, expected) in cases {
            assert_eq!(actual, expected);
        }
    }
}
