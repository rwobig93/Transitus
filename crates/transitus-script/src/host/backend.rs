use std::future::Future;
use std::pin::Pin;

use serde_json::Value;
use transitus_core::logging::Secret;
use transitus_core::model::CredentialRef;

use crate::api::{Api, ApiError, CancelToken, Request, SecretGrant};

/// The future an [`ApiBackend`] call returns. It is driven on the run's own thread, so it need
/// not be `Send`.
pub type BackendFuture<'a, T> = Pin<Box<dyn Future<Output = Result<T, ApiError>> + 'a>>;

/// Where an in-process script's API calls go: the [`Api`] of this process (the GUI, a headless
/// CLI run), or the API of another process, such as a running GUI the CLI (8-4) forwards a run
/// to over the local JSON-RPC API. The capabilities, limits and cancellation stay with the
/// script host either way.
pub trait ApiBackend: Send + Sync {
    /// Runs one request, as [`Api::call`] does.
    fn call<'a>(&'a self, request: Request, cancel: &'a CancelToken) -> BackendFuture<'a, Value>;

    /// A vault entry's password for a caller whose `grant` allows it, as
    /// [`Api::resolve_secret`] does.
    fn resolve_secret<'a>(
        &'a self,
        id: CredentialRef,
        grant: &'a dyn SecretGrant,
        cancel: &'a CancelToken,
    ) -> BackendFuture<'a, Secret<String>>;
}

impl ApiBackend for Api {
    fn call<'a>(&'a self, request: Request, cancel: &'a CancelToken) -> BackendFuture<'a, Value> {
        Box::pin(Api::call(self, request, cancel))
    }

    fn resolve_secret<'a>(
        &'a self,
        id: CredentialRef,
        grant: &'a dyn SecretGrant,
        cancel: &'a CancelToken,
    ) -> BackendFuture<'a, Secret<String>> {
        Box::pin(Api::resolve_secret(self, id, grant, cancel))
    }
}
