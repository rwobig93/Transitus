//! The in-process script host: runs Lua (and the JavaScript) scripts against the
//! automation API, and hands Python scripts to the out-of-process runner.
//!
//! - [`ScriptHost::run`] runs one script: [`EngineRegistry`] picks the engine by extension
//!   (`.lua`/`.luau` here, `.js`, `.mjs` from JavaScript scripting, `.py` to an [`ExternalRunner`]); the script's
//!   [`Manifest`] becomes its [`Capabilities`] (for a script without one, a hash-pinned grant
//!   of the user's [`ScriptGrants`] file when the host has one); a [`Budget`] applies the
//!   [`Limits`] and the run's the automation API cancel token; print output and the outcome go to a
//!   [`LogSink`].
//! - [`ScriptEngine`] is the trait an in-process language implements; it reaches the API and
//!   the gated [`System`] operations only through [`RunContext::call`].
//! - [`ScriptLibrary`] is the folder of scripts the GUI offers; [`BuiltinLibrary`] the read-only
//!   folder of built-in scripts the package carries.
//!
//! # Security
//!
//! This is the sandbox boundary for Lua and JavaScript (security.md section 1, "script sandbox
//! escape"); Python is outside it by design. Engines start with no filesystem, process,
//! network or automation API access (only `api.version`, `run.info` and the run's own
//! `run.set_progress` and `run.set_result`). A manifest re-grants
//! explicit allow-lists only - API scopes (the local API's [`crate::rpc::Scope`] vocabulary),
//! folders (canonicalized, so `..` and symlinks cannot leave them), programs, `host:port`
//! endpoints and vault entries - and anything else fails with `PermissionDenied`. A grant in
//! the grants file lists the same keys and is only used for a script without a manifest whose
//! canonical path lies inside the library and whose source matches the pinned SHA-256. A script
//! cannot write script files in its own folder, the library or the built-in scripts folder. Its
//! manifest is still its author's word, so the grants that reach past its folder
//! and tab ([`RiskyGrants`]) also need the user's consent to that exact manifest
//! ([`ScriptConsents`], checked by a host built [`ScriptHost::with_consents`]). An RDP drive
//! share a script saves must also lie inside its folders. The API scopes are reach: see
//! [`Manifest`] for what `sessions:write` and `tabs:write` hand over. A vault secret reaches a
//! script only through [`RunContext::resolve_secret`] for an entry its manifest lists, and
//! engines hand it over as an opaque value that can be sent to a tab but not printed. A script
//! secret reaches a script as text through `secrets.get` only when the run holds
//! `secrets:read`, its manifest's `secrets` list names it and the secret's allowed scripts name
//! the identity the host derived from the file ([`ScriptIdentities`]); the run's output, errors
//! and reports show `<secret>` instead of it. Memory, steps and wall clock are limited per run; the host enforces the wall clock and cancellation around every
//! blocking call itself, since an engine's interrupt only fires between script operations
//! (a single long native call, such as one huge string operation, runs to its end first).

mod backend;
mod bound;
mod builtin;
mod capabilities;
mod consent;
mod engine_trait;
mod grants;
mod identity;
mod library;
mod limits;
mod log;
mod params;
mod registry;
mod resolved;
mod run;
mod secrets;
mod system;
#[cfg(test)]
pub(crate) mod test_support;

pub use backend::{ApiBackend, BackendFuture};
pub use bound::{BoundError, BoundFailure, BoundSecrets};
pub use builtin::{BuiltinLibrary, BuiltinRunGate, BuiltinRunsOff};
pub use capabilities::{Capabilities, Endpoint, MANIFEST_MARKER, Manifest, PARAMETERS_MARKER};
pub(crate) use capabilities::{check_secret_count, manifest_block};
pub use consent::{
    ConsentRecord, ConsentSubject, ManifestDigest, QUESTION_CLOSING, RiskyGrants, ScriptConsents,
    title as consent_title,
};
pub(crate) use engine_trait::CallSet;
pub use engine_trait::{MAX_SCRIPT_BYTES, RunContext, Script, ScriptEngine};
pub use grants::{GrantLookup, LoadedGrants, ScriptGrants};
pub use identity::ScriptIdentities;
pub use library::{ImportError, ImportHooks, LibraryScript, ScriptLibrary};
pub use limits::{Budget, Limits, Stop};
pub use log::{FileLog, LogSink, LogStream, MemoryLog, RunLog};
pub use params::{
    AppliedSettings, AskMode, ParamError, Parameters, Resolved, ResultWindow, StaleOverride,
    StalePart,
};
pub use registry::{Dispatch, EngineRegistry, ExternalRun, ExternalRunner};
pub use resolved::{VaultFields, VaultReader, VaultRequest, VaultValues};
pub use run::{RunOrigin, RunRequest, ScriptHost};
pub use secrets::RunSecrets;
pub(crate) use secrets::{HandleParam, HandleSlots};
pub(crate) use system::{ExchangeParams, ExecParams, ExecResult, PathParams, WriteParams};
pub use system::{MAX_TRANSFER_BYTES, System};
