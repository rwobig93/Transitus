//! The Python runner: runs `.py` scripts in a separate interpreter process that reaches
//! Transitus only through the local JSON-RPC API, with the `transitus` client package
//! on its path.
//!
//! # Python is not sandboxed
//!
//! Unlike Lua and JavaScript, a Python script runs with everything the current OS user may do:
//! it can read and write files, run programs and open connections, and nothing here stops it.
//! What it can do *in Transitus* is bounded by one thing only: the short-lived token the runner
//! issues for the run, scoped to the API scopes the script's manifest lists and checked by the
//! server on every call. The OS limits (a Job Object on Windows, rlimits and a process group on
//! Unix) are a denial-of-service backstop, not a security boundary.
//!
//! # A run
//!
//! 1. The manifest ([`PythonManifest`]) names the API scopes; anything else is an error. A
//!    script without one takes the `api` scopes of a matching grants file entry, and an entry
//!    that lists in-process keys fails the run the same way.
//! 2. The interpreter - the bundled python-build-standalone runtime, or a configured system
//!    Python - must be 3.11 or newer ([`Interpreter::probe`]).
//! 3. A private run directory receives the script arguments, as text and typed by the
//!    script's parameter declarations, and, when the manifest grants any scope, the token
//!    file. The child learns the endpoint from `TRANSITUS_API_ENDPOINT`, the arguments file
//!    from `TRANSITUS_RUN_ARGS_FILE` and the token file from `TRANSITUS_API_TOKEN_FILE`; the
//!    token itself is never in its arguments or environment.
//! 4. The interpreter runs isolated (`-I`: no user site-packages, `PYTHON*` variables ignored,
//!    no implicit current directory) under the OS limits; a small bootstrap puts the client
//!    package and the script's folder on `sys.path` and runs the script as `__main__`.
//! 5. Output lines go to the run log (bounded, with the token redacted); the wall clock, a cancel
//!    or a breached limit ends the whole process tree.
//! 6. The token is revoked and the run directory deleted on every exit path.
//!
//! Register with [`crate::host::EngineRegistry::register_external`] under
//! [`PythonRunner::EXTENSION`].

mod interpreter;
#[cfg(unix)]
mod limits_unix;
#[cfg(windows)]
mod limits_windows;
mod manifest;
mod output;
mod run_args;
mod run_dir;
mod runner;
#[cfg(test)]
mod tests;
mod token;

pub use interpreter::{Interpreter, InterpreterSource, MIN_VERSION, PythonConfig};
pub use manifest::PythonManifest;
pub use runner::PythonRunner;
pub use token::{IssuedToken, TokenIssuer};

#[cfg(unix)]
use limits_unix::{ProcessTree, exit_breach};
#[cfg(windows)]
use limits_windows::{ProcessTree, exit_breach};

/// A limit the OS reported as breached.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Breach {
    #[cfg_attr(
        not(windows),
        expect(dead_code, reason = "only the Job Object reports memory breaches")
    )]
    Memory,
    CpuTime,
}
