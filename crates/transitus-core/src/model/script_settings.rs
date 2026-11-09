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
//! ```
//!
//! The types are neutral (no script host types), so the script host converts them. A secret's
//! value is never stored here: a parameter holds only the [`ScriptSecretName`] bound to it.
//!
//! Anything wrong with the file (TOML errors, an unknown key, a bad identity or secret name, a
//! script listed twice, a limit exceeded) makes the whole file ignored; [`ScriptSettings::update`]
//! refuses to rewrite such a file, so nothing the user typed is lost.

use std::collections::BTreeMap;
use std::fs;
use std::io::{self, Read};
use std::path::{Path, PathBuf};
use std::time::{Duration, SystemTime};

use serde::{Deserialize, Serialize};

use super::script_secret::{ScriptIdentity, ScriptSecretName};
use super::script_triggers::ScriptTriggers;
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

/// The user's choices for one parameter.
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
}

impl ParamOverride {
    pub fn is_empty(&self) -> bool {
        self.default.is_none() && self.secret.is_none()
    }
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
    /// When the script runs by itself.
    #[serde(
        default,
        rename = "trigger",
        skip_serializing_if = "ScriptTriggers::is_empty"
    )]
    pub triggers: ScriptTriggers,
}

impl ScriptEntry {
    /// Nothing chosen: the script runs as declared.
    pub fn is_empty(&self) -> bool {
        self.ask.is_none()
            && self.result_window.is_none()
            && self.parameters.iter().all(ParamOverride::is_empty)
            && self.triggers.is_empty()
    }

    pub fn parameter(&self, name: &str) -> Option<&ParamOverride> {
        self.parameters.iter().find(|param| param.name == name)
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

    /// Drops parameter choices that choose nothing.
    fn compact(&mut self) {
        self.parameters.retain(|param| !param.is_empty());
    }

    /// Checks the limits a saved entry keeps: parameter count, names and default values.
    pub fn check(&self) -> Result<(), String> {
        if self.parameters.len() > ScriptSettings::MAX_PARAMS_PER_SCRIPT {
            return Err(format!(
                "it has more than {} parameters",
                ScriptSettings::MAX_PARAMS_PER_SCRIPT
            ));
        }
        for (index, param) in self.parameters.iter().enumerate() {
            if !Self::name_ok(&param.name) {
                return Err("a parameter name is not [A-Za-z_][A-Za-z0-9_-]{0,63}".to_owned());
            }
            if self.parameters[..index]
                .iter()
                .any(|seen| seen.name == param.name)
            {
                return Err(format!("`{}` is listed more than once", param.name));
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
                return Err(format!("the default of `{}` {problem}", param.name));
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
            entries: self.read(),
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
    /// written. Blocks while another writer holds the lock, so call it from a blocking thread.
    pub fn update(
        &self,
        identity: &ScriptIdentity,
        change: impl FnOnce(&mut ScriptEntry),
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

        let mut entries = self.read().map_err(invalid)?;
        let mut entry = entries.remove(identity).unwrap_or_default();
        change(&mut entry);
        entry.compact();
        entry.check().map_err(invalid)?;
        entry
            .triggers
            .validate()
            .map_err(|err| invalid(err.to_string()))?;
        if !entry.is_empty() {
            entries.insert(identity.clone(), entry);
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
        let text = Self::render(&entries).map_err(invalid)?;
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

    fn render(entries: &BTreeMap<ScriptIdentity, ScriptEntry>) -> Result<String, String> {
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
        toml::to_string(&saved).map_err(|err| err.to_string())
    }

    fn read(&self) -> Result<BTreeMap<ScriptIdentity, ScriptEntry>, String> {
        let file = match fs::File::open(&self.file) {
            Ok(file) => file,
            Err(err) if err.kind() == io::ErrorKind::NotFound => return Ok(BTreeMap::new()),
            Err(err) => return Err(format!("it cannot be read: {err}")),
        };
        let mut text = String::new();
        match file
            .take(Self::MAX_FILE_BYTES + 1)
            .read_to_string(&mut text)
        {
            Ok(len) if len as u64 > Self::MAX_FILE_BYTES => Err(format!(
                "it is larger than {} KiB",
                Self::MAX_FILE_BYTES / 1024
            )),
            Ok(_) => Self::parse(&text),
            Err(err) if err.kind() == io::ErrorKind::InvalidData => {
                Err("it is not UTF-8 text".to_owned())
            }
            Err(err) => Err(format!("it cannot be read: {err}")),
        }
    }

    fn parse(text: &str) -> Result<BTreeMap<ScriptIdentity, ScriptEntry>, String> {
        #[derive(Deserialize)]
        #[serde(deny_unknown_fields)]
        struct File {
            version: u32,
            #[serde(default)]
            script: Vec<toml::Table>,
        }

        let file: File = toml::from_str(text).map_err(|err| err.message().to_owned())?;
        if file.version != Self::VERSION {
            return Err(format!(
                "`version = {}` is not supported (expected {})",
                file.version,
                Self::VERSION
            ));
        }
        if file.script.len() > Self::MAX_SCRIPTS {
            return Err(format!("it has more than {} scripts", Self::MAX_SCRIPTS));
        }
        let mut entries = BTreeMap::new();
        for (index, mut table) in file.script.into_iter().enumerate() {
            let at = |problem: String| format!("script {}: {problem}", index + 1);
            let id = match table.remove("id") {
                Some(toml::Value::String(id)) => {
                    ScriptIdentity::parse(&id).map_err(|err| at(err.to_string()))?
                }
                Some(_) => return Err(at("`id` is not a string".to_owned())),
                None => return Err(at("it has no `id`".to_owned())),
            };
            let entry: ScriptEntry = toml::Value::Table(table)
                .try_into()
                .map_err(|err: toml::de::Error| at(err.message().to_owned()))?;
            entry.check().map_err(at)?;
            if entries.insert(id.clone(), entry).is_some() {
                return Err(at(format!("`{id}` is listed more than once")));
            }
        }
        Ok(entries)
    }
}

/// The settings file as read once, to look up any number of scripts.
#[derive(Clone, Debug)]
pub struct LoadedSettings {
    entries: Result<BTreeMap<ScriptIdentity, ScriptEntry>, String>,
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
        self.entries.as_ref().err().map(String::as_str)
    }

    /// Every script with choices, or why the file is ignored.
    pub fn entries(&self) -> Result<&BTreeMap<ScriptIdentity, ScriptEntry>, &str> {
        self.entries.as_ref().map_err(String::as_str)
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
        }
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
}
