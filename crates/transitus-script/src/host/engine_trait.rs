use std::collections::BTreeMap;
use std::fs;
use std::io::Read;
use std::path::{Path, PathBuf};
use std::task::Poll;

use serde_json::Value;
use transitus_core::logging::Secret;
use transitus_core::model::CredentialRef;

use super::backend::{ApiBackend, BackendFuture};
use super::capabilities::Capabilities;
use super::limits::{Budget, Stop};
use super::log::RunLog;
use super::system::{System, stopped};
use crate::api::{ApiError, CallOrigin, EngineId, Request, ScriptError};

/// The largest script file the host loads.
pub const MAX_SCRIPT_BYTES: u64 = 4 * 1024 * 1024;

/// A script file, read once before it runs.
#[derive(Clone, Debug)]
pub struct Script {
    path: PathBuf,
    source: String,
}

impl Script {
    pub fn load(path: &Path) -> Result<Self, ApiError> {
        let mut source = String::new();
        let read = fs::File::open(path)
            .and_then(|file| file.take(MAX_SCRIPT_BYTES + 1).read_to_string(&mut source));
        match read {
            Ok(len) if len as u64 > MAX_SCRIPT_BYTES => Err(ApiError::invalid(format!(
                "the script is larger than {MAX_SCRIPT_BYTES} bytes"
            ))),
            Ok(_) => Ok(Self::new(path, source)),
            Err(err) if err.kind() == std::io::ErrorKind::InvalidData => {
                Err(ApiError::invalid("the script is not UTF-8 text"))
            }
            Err(err) => Err(ApiError::not_found(format!(
                "the script could not be read: {err}"
            ))),
        }
    }

    pub fn new(path: &Path, source: impl Into<String>) -> Self {
        Self {
            path: path.to_owned(),
            source: source.into(),
        }
    }

    pub fn path(&self) -> &Path {
        &self.path
    }

    pub fn source(&self) -> &str {
        &self.source
    }

    /// The SHA-256 of the source as read (the file's bytes) in lowercase hex: what a grant in
    /// the grants file pins.
    pub fn sha256(&self) -> String {
        use sha2::{Digest, Sha256};
        use std::fmt::Write;

        Sha256::digest(self.source.as_bytes()).iter().fold(
            String::with_capacity(64),
            |mut hex, byte| {
                let _ = write!(hex, "{byte:02x}");
                hex
            },
        )
    }

    /// The file name, as error messages and logs name the script.
    pub fn name(&self) -> String {
        self.path.file_name().map_or_else(
            || self.path.display().to_string(),
            |name| name.to_string_lossy().into_owned(),
        )
    }

    /// The folder relative paths of the script start from.
    pub fn folder(&self) -> &Path {
        self.path.parent().unwrap_or(Path::new("."))
    }

    /// The lowercase file extension, without the dot.
    pub fn extension(&self) -> Option<String> {
        self.path
            .extension()
            .map(|ext| ext.to_string_lossy().to_ascii_lowercase())
    }

    /// The folder tree the script may import files from: `library` when the script lies
    /// inside it, otherwise the script's own folder.
    pub fn module_root(&self, library: Option<&Path>) -> PathBuf {
        let canonical = |path: &Path| {
            let path = if path.as_os_str().is_empty() {
                Path::new(".")
            } else {
                path
            };
            fs::canonicalize(path).unwrap_or_else(|_| path.to_owned())
        };
        let script = canonical(&self.path);
        library
            .map(canonical)
            .filter(|root| script.starts_with(root))
            .unwrap_or_else(|| canonical(self.folder()))
    }
}

/// Where a run's API calls go and who they are made for. Every call carries the origin, so no
/// call of an unattended run can be taken for an attended one.
#[derive(Clone, Copy)]
pub(crate) struct Calls<'a> {
    pub api: &'a dyn ApiBackend,
    pub origin: &'a CallOrigin,
}

/// Everything an in-process engine needs for one run. Its calls are where the shared limits
/// are enforced from outside the engine: each blocking operation stops at the run's
/// wall-clock deadline or cancel, even when the engine's own interrupt cannot fire.
pub struct RunContext<'a> {
    pub script: &'a Script,
    /// The `--arg k=v` pairs of a CLI run or a button's arguments.
    pub args: &'a BTreeMap<String, String>,
    pub capabilities: &'a Capabilities,
    pub budget: &'a Budget,
    pub log: &'a RunLog,
    /// The folder tree an engine may load further source files from; see
    /// [`Script::module_root`].
    pub module_root: &'a Path,
    calls: Calls<'a>,
    runtime: &'a tokio::runtime::Runtime,
}

impl<'a> RunContext<'a> {
    /// The name of the method that reads a vault secret. It is not in [`Request`]: engines
    /// register it to call [`RunContext::resolve_secret`] and hand the script an opaque value
    /// that can only be sent to a tab.
    pub const RESOLVE_SECRET: &'static str = "vault.resolve";

    pub(crate) fn new(
        script: &'a Script,
        args: &'a BTreeMap<String, String>,
        capabilities: &'a Capabilities,
        budget: &'a Budget,
        log: &'a RunLog,
        calls: Calls<'a>,
        runtime: &'a tokio::runtime::Runtime,
    ) -> Self {
        Self {
            script,
            args,
            capabilities,
            budget,
            log,
            module_root: script.folder(),
            calls,
            runtime,
        }
    }

    /// Replaces the module root, which starts as the script's own folder.
    #[must_use]
    pub(crate) fn with_module_root(mut self, root: &'a Path) -> Self {
        self.module_root = root;
        self
    }

    /// Every method an engine registers, `<namespace>.<function>`: the API's
    /// ([`Request::METHODS`]) and the capability-gated ones ([`System::METHODS`]), but not
    /// [`RunContext::RESOLVE_SECRET`], which returns a secret rather than JSON.
    pub fn methods() -> impl Iterator<Item = &'static str> {
        Request::METHODS
            .iter()
            .map(|info| info.name)
            .chain(System::METHODS.iter().copied())
    }

    /// Runs method `method` (one of [`RunContext::methods`]) with its JSON params. This is the
    /// one dispatch point of every in-process engine: API requests need the run's API scope
    /// ([`Capabilities::check_request`]) before they reach the local or forwarded backend.
    pub fn call(&self, method: &str, params: Value) -> Result<Value, ApiError> {
        if Self::runs_alone(method) {
            self.budget.check().map_err(stopped)?;
            return System::new(self.capabilities, self.budget).call(method, params);
        }
        self.bounded(self.start(method, params)?)
    }

    /// Whether `method` is one of the capability-gated [`System`] methods, which block the
    /// calling thread and so never join a [`CallSet`].
    pub(crate) fn runs_alone(method: &str) -> bool {
        System::METHODS.contains(&method)
    }

    /// Whether the backend takes several of this run's API calls at once.
    pub(crate) fn concurrent_calls(&self) -> bool {
        self.calls.api.concurrent_calls()
    }

    /// The budget, params and scope checks of API method `method` (one that does not
    /// [`RunContext::runs_alone`]), then the backend's call, not polled yet.
    pub(crate) fn start(
        &self,
        method: &str,
        params: Value,
    ) -> Result<BackendFuture<'a, Value>, ApiError> {
        self.budget.check().map_err(stopped)?;
        let request = Request::from_json(method, params)?;
        self.capabilities.check_request(&request)?;
        let budget: &'a Budget = self.budget;
        let cancel = budget.cancel_token();
        if matches!(request, Request::ListVault(_)) {
            return Ok(self.calls.api.list_vault(self.capabilities, cancel));
        }
        Ok(self.calls.api.call_as(request, self.calls.origin, cancel))
    }

    /// A vault secret, if the run's capabilities list `id`.
    pub fn resolve_secret(&self, id: CredentialRef) -> Result<Secret<String>, ApiError> {
        self.budget.check().map_err(stopped)?;
        self.bounded(self.calls.api.resolve_secret(
            id,
            self.capabilities,
            self.calls.origin,
            self.budget.cancel_token(),
        ))
    }

    /// The run's async runtime, for engines with async bindings.
    pub fn runtime(&self) -> &tokio::runtime::Runtime {
        self.runtime
    }

    /// Runs `operation` until it finishes or the run's deadline passes.
    fn bounded<T>(
        &self,
        operation: impl Future<Output = Result<T, ApiError>>,
    ) -> Result<T, ApiError> {
        let deadline = tokio::time::Instant::from_std(self.budget.deadline());
        self.runtime
            .block_on(async { tokio::time::timeout_at(deadline, operation).await })
            .unwrap_or_else(|_| Err(stopped(self.budget.stop(Stop::WallClock))))
    }
}

/// API calls of one run in flight together on the run's runtime, in the order they were
/// started, each with the tag `T` its caller settles it by.
pub(crate) struct CallSet<'a, T> {
    calls: Vec<(T, BackendFuture<'a, Value>)>,
}

impl<T> Default for CallSet<'_, T> {
    fn default() -> Self {
        Self { calls: Vec::new() }
    }
}

impl<'a, T> CallSet<'a, T> {
    pub fn len(&self) -> usize {
        self.calls.len()
    }

    pub fn is_empty(&self) -> bool {
        self.calls.is_empty()
    }

    pub fn push(&mut self, tag: T, call: BackendFuture<'a, Value>) {
        self.calls.push((tag, call));
    }

    /// Drops the earliest call still in flight and returns its tag.
    pub fn abandon(&mut self) -> Option<T> {
        (!self.calls.is_empty()).then(|| self.calls.remove(0).0)
    }

    /// Waits for a call to finish and returns its tag and result. Calls are polled in the
    /// order they were started, so each reaches its first await in that order. When the run's
    /// deadline passes or it is cancelled first, fails with the run's stop as
    /// [`RunContext::call`] does and keeps the calls in the set.
    pub fn next(
        &mut self,
        context: &RunContext<'_>,
    ) -> Result<(T, Result<Value, ApiError>), ApiError> {
        let budget = context.budget;
        let deadline = tokio::time::Instant::from_std(budget.deadline());
        let calls = &mut self.calls;
        let finished = context.runtime.block_on(async {
            let mut cancelled = std::pin::pin!(budget.cancel_token().cancelled());
            let first = std::future::poll_fn(|cx| {
                let done = calls.iter_mut().enumerate().find_map(|(index, (_, call))| {
                    match call.as_mut().poll(cx) {
                        Poll::Ready(result) => Some((index, result)),
                        Poll::Pending => None,
                    }
                });
                match done {
                    Some(done) => Poll::Ready(Some(done)),
                    None => cancelled.as_mut().poll(cx).map(|()| None),
                }
            });
            tokio::time::timeout_at(deadline, first).await
        });
        match finished {
            Ok(Some((index, result))) => Ok((calls.remove(index).0, result)),
            Ok(None) => Err(stopped(budget.stop(Stop::Cancelled))),
            Err(_) => Err(stopped(budget.stop(Stop::WallClock))),
        }
    }
}

/// An in-process script language (Lua here, JavaScript in JavaScript scripting). The engine starts with no
/// ambient filesystem, process or network access; everything a script reaches goes through
/// [`RunContext::call`], so the capabilities and limits are the host's, not the engine's.
///
/// - load and run: [`ScriptEngine::run`] compiles the script and runs its top-level chunk on
///   the calling thread, returning when it ends;
/// - cancel: there is no method - the engine's interrupt hook ticks [`RunContext::budget`],
///   which fails once the run's the automation API cancel token fires or a limit is hit, and must turn that
///   failure into an error that ends the script;
/// - errors: every failure is a [`ScriptError`] with this engine's id; an API error raised in
///   the script keeps its kind ([`ScriptError::from_api`]).
pub trait ScriptEngine: Send + Sync {
    fn id(&self) -> EngineId;

    /// Lowercase file extensions without the dot, e.g. `["lua"]`.
    fn extensions(&self) -> &'static [&'static str];

    /// What starts a line comment, where the capability manifest is read from.
    fn comment_prefix(&self) -> &'static str;

    fn run(&self, context: &RunContext<'_>) -> Result<(), ScriptError>;
}

/// Gives `error` the kind of the run's stop when the run was stopped, whatever error the
/// engine surfaced for it (a script may catch the first one and fail later on another).
pub(crate) fn classify(error: ScriptError, budget: &Budget) -> ScriptError {
    match budget.stopped() {
        Some(stop) if error.kind != stop.kind() => ScriptError {
            kind: stop.kind(),
            message: stop.to_string(),
            ..error
        },
        _ => error,
    }
}
