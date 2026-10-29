//! The local JSON-RPC API (8-3): the 8-1 [`crate::api`] model served to out-of-process clients
//! (the CLI, the Python runner and package) over a per-user named pipe on Windows or a Unix
//! socket under `$XDG_RUNTIME_DIR` on Linux.
//!
//! Two independent controls guard it (`docs/dev/security-model.md`, Local API and scripting):
//! - The OS: the pipe's DACL grants only the current user's SID, rejects remote clients and is
//!   created as the first instance (a squatter makes start fail); the socket directory is 0700
//!   and the socket 0600, and nothing falls back to `/tmp`.
//! - A token: a connection's first request must be [`protocol::AUTHENTICATE`] with the
//!   per-install [`BearerToken`] (kept in the OS keyring) or a [`ScopedToken`], compared in
//!   constant time; anything else closes the connection before the API is reached.
//!
//! On top: per-method scopes for scoped tokens ([`Scope::required_for`]), a per-connection rate
//! limit, a request size limit, a connection limit, and no tokens or params in logs.
//!
//! Who calls: a scoped token carries the script name, whether anyone attends the run and the
//! run's key and the tab it is bound to from the owner that issued it ([`RunClaims`]); an owner
//! connection is anonymous, attended and reaches every tab until it says otherwise with
//! [`protocol::SET_ORIGIN`]. Every call reaches [`crate::api::Api::call_as`] with that origin, so
//! an unattended run never shows a dialog and a bound run never acts on another tab.
//!
//! Embedding: resolve [`LocalApiState`] from the effective settings, build an [`Authenticator`]
//! from [`BearerToken::load_or_create`] over [`KeyringTokenStore`], then
//! [`RpcServer::start`] with [`Endpoint::for_current_user`]. Clients use [`RpcClient`].

mod auth;
mod client;
pub mod protocol;
mod redact;
mod server;
#[cfg(unix)]
mod transport_unix;
#[cfg(windows)]
mod transport_windows;

use std::io;
use std::path::PathBuf;

pub use auth::{
    AuthError, Authenticator, BearerToken, Clock, KeyringTokenStore, MAX_LABEL_CHARS,
    MAX_SCOPED_TTL, RateLimit, RunClaims, Scope, ScopedToken, TokenId, TokenStore,
};
pub use client::RpcClient;
pub use protocol::{FaultData, RpcErrorCode, RpcFault};
pub use server::{LocalApiState, RpcConfig, RpcHandle, RpcServer};
#[cfg(unix)]
pub use transport_unix::Endpoint;
#[cfg(unix)]
use transport_unix::{Listener, connect};
#[cfg(windows)]
pub use transport_windows::Endpoint;
#[cfg(windows)]
pub(crate) use transport_windows::current_user_sid;
#[cfg(windows)]
use transport_windows::{Listener, connect};

#[derive(Debug, thiserror::Error)]
pub enum RpcError {
    #[error("{0}")]
    Disabled(LocalApiState),
    #[error(
        "XDG_RUNTIME_DIR is not set to an absolute path; the local API needs the per-user \
         runtime directory and never falls back to /tmp"
    )]
    NoRuntimeDir,
    #[error("{} is not safe for the local API: {reason}", path.display())]
    UnsafePath { path: PathBuf, reason: &'static str },
    #[error("another process already serves the local API at {0}")]
    AlreadyRunning(String),
    #[error("no Transitus instance serves the local API at {0}")]
    NotRunning(String),
    #[error("the local API at {0} is not served by the current user")]
    UntrustedServer(String),
    #[error(transparent)]
    Auth(#[from] AuthError),
    #[error(transparent)]
    Io(#[from] io::Error),
    /// The server answered with an error.
    #[error(transparent)]
    Remote(#[from] RpcFault),
    #[error("the server closed the connection")]
    Closed,
    #[error("the server sent an invalid response: {0}")]
    Protocol(String),
}

impl RpcError {
    /// The server's error code, when the server answered with an error.
    pub fn code(&self) -> Option<RpcErrorCode> {
        match self {
            Self::Remote(fault) => fault.error_code(),
            _ => None,
        }
    }
}
