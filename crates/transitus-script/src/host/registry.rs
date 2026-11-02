use std::collections::BTreeMap;
use std::path::Path;
use std::sync::Arc;

use transitus_core::model::ScriptIdentity;

use super::engine_trait::{Script, ScriptEngine};
use super::grants::GrantLookup;
use super::limits::Limits;
use super::log::RunLog;
use super::run::RunOrigin;
use crate::api::{ApiError, CancelToken, EngineId, ScriptError};
use crate::lua::LuaEngine;

/// A language run outside this process (Python, 8-7). The registry only hands the run over;
/// the runner owns the process, its token and OS limits, and is not sandboxed like an
/// in-process engine.
pub trait ExternalRunner: Send + Sync {
    fn engine(&self) -> EngineId;

    /// Runs the script to its end on the calling thread.
    fn run(&self, run: ExternalRun<'_>) -> Result<(), ScriptError>;
}

/// What an [`ExternalRunner`] gets for one run.
pub struct ExternalRun<'a> {
    pub script: &'a Script,
    pub args: &'a BTreeMap<String, String>,
    pub limits: &'a Limits,
    pub cancel: &'a CancelToken,
    pub log: &'a RunLog,
    /// What the grants file says about the script. A runner uses it only when the script has
    /// no manifest of its own; [`GrantLookup::NoEntry`] when the host has no grants file.
    pub grant: &'a GrantLookup,
    /// Who the run is for; the runner puts it in the token its child authenticates with.
    pub origin: &'a RunOrigin,
    /// The script's identity as the host derived it from the file
    /// ([`super::ScriptIdentities`]); `None` when the host has none, and then the run reaches no
    /// script secret. The runner puts it in the token too.
    pub identity: Option<&'a ScriptIdentity>,
}

/// How a script is run, chosen by its file extension.
#[derive(Clone, Copy)]
pub enum Dispatch<'a> {
    InProcess(&'a dyn ScriptEngine),
    External(&'a dyn ExternalRunner),
}

impl Dispatch<'_> {
    pub fn engine(&self) -> EngineId {
        match self {
            Self::InProcess(engine) => engine.id(),
            Self::External(runner) => runner.engine(),
        }
    }
}

/// The script languages by file extension.
#[derive(Default)]
pub struct EngineRegistry {
    in_process: Vec<Arc<dyn ScriptEngine>>,
    external: Vec<(&'static str, Arc<dyn ExternalRunner>)>,
}

impl EngineRegistry {
    /// No languages.
    pub fn new() -> Self {
        Self::default()
    }

    /// The in-process engines: Lua (`.lua`, `.luau`) and JavaScript (`.js`, `.mjs`). Python (`.py`)
    /// is not built in: its runner needs the local API's token issuer and endpoint, so whoever
    /// serves the API (the GUI, the CLI) adds it with [`EngineRegistry::register_external`].
    pub fn builtin() -> Self {
        let mut registry = Self::new();
        registry.register(Arc::new(LuaEngine));
        registry.register(Arc::new(crate::js::JsEngine));
        registry
    }

    /// Adds an in-process engine for its extensions; a later registration wins.
    pub fn register(&mut self, engine: Arc<dyn ScriptEngine>) {
        self.in_process.insert(0, engine);
    }

    /// Hands `.extension` scripts (lowercase, no dot) to an out-of-process runner.
    pub fn register_external(&mut self, extension: &'static str, runner: Arc<dyn ExternalRunner>) {
        self.external.insert(0, (extension, runner));
    }

    /// Every extension some engine or runner handles.
    pub fn extensions(&self) -> Vec<&'static str> {
        let mut all: Vec<&'static str> = self
            .in_process
            .iter()
            .flat_map(|engine| engine.extensions().iter().copied())
            .chain(self.external.iter().map(|(ext, _)| *ext))
            .collect();
        all.sort_unstable();
        all.dedup();
        all
    }

    /// How a script at `path` is run.
    pub fn resolve(&self, path: &Path) -> Result<Dispatch<'_>, ApiError> {
        let extension = path
            .extension()
            .map(|ext| ext.to_string_lossy().to_ascii_lowercase())
            .unwrap_or_default();
        if let Some(engine) = self
            .in_process
            .iter()
            .find(|engine| engine.extensions().contains(&extension.as_str()))
        {
            return Ok(Dispatch::InProcess(engine.as_ref()));
        }
        if let Some((_, runner)) = self.external.iter().find(|(ext, _)| *ext == extension) {
            return Ok(Dispatch::External(runner.as_ref()));
        }
        Err(ApiError::invalid(format!(
            "no script engine runs `.{extension}` files"
        )))
    }
}
