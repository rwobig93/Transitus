use std::future::Future;
use std::pin::Pin;

use serde_json::Value;
use transitus_core::logging::Secret;
use transitus_core::model::CredentialRef;

use crate::api::{Api, ApiError, CallOrigin, CancelToken, NoParams, Request, RunKey, SecretGrant};

/// The future an [`ApiBackend`] call returns. It is driven on the run's own thread, so it need
/// not be `Send`.
pub type BackendFuture<'a, T> = Pin<Box<dyn Future<Output = Result<T, ApiError>> + 'a>>;

/// Where an in-process script's API calls go: the [`Api`] of this process (the GUI, a headless
/// CLI run), or the API of another process, such as a running GUI the CLI forwards a run
/// to over the local JSON-RPC API. The capabilities, limits and cancellation stay with the
/// script host either way.
pub trait ApiBackend: Send + Sync {
    /// Runs one request for `origin`, as [`Api::call_as`] does. Every implementation must hand
    /// the origin on, whatever way its API takes it: an origin that is lost makes an
    /// unattended run look attended, so there is no default.
    fn call_as<'a>(
        &'a self,
        request: Request,
        origin: &'a CallOrigin,
        cancel: &'a CancelToken,
    ) -> BackendFuture<'a, Value>;

    /// Runs one request for an anonymous, attended caller, as [`Api::call`] does.
    fn call<'a>(&'a self, request: Request, cancel: &'a CancelToken) -> BackendFuture<'a, Value> {
        Box::pin(async move {
            let origin = CallOrigin::anonymous();
            self.call_as(request, &origin, cancel).await
        })
    }

    /// `vault.list` with the user names `grant` allows, as [`Api::list_vault`] does. A backend
    /// that cannot see the vault itself, such as another process's API, lists ids only.
    fn list_vault<'a>(
        &'a self,
        _grant: &'a dyn SecretGrant,
        cancel: &'a CancelToken,
    ) -> BackendFuture<'a, Value> {
        self.call(Request::ListVault(NoParams::default()), cancel)
    }

    /// A vault entry's password for a caller whose `grant` allows it, as
    /// [`Api::resolve_secret`] does.
    fn resolve_secret<'a>(
        &'a self,
        id: CredentialRef,
        grant: &'a dyn SecretGrant,
        origin: &'a CallOrigin,
        cancel: &'a CancelToken,
    ) -> BackendFuture<'a, Secret<String>>;

    /// Whether one run may have several calls of this backend in flight at once, as a
    /// JavaScript `Promise.all` does; otherwise each call ends before the next starts. A
    /// backend that says so must start each call's work in the order the calls are first
    /// polled, so calls a script makes without awaiting keep their order.
    fn concurrent_calls(&self) -> bool {
        false
    }

    /// The run `run` ended, whichever way: the API forgets the secrets the user typed for it.
    /// [`super::ScriptHost::run`] calls it once per run, also when the run fails or panics. A
    /// backend whose API lives in another process keeps the default and relies on that
    /// process forgetting the run when the connection that made its calls closes.
    fn end_run(&self, _run: &RunKey) {}

    /// `text` with what the API hides in `run`'s reports hidden: the secrets the user typed for
    /// it and the script secrets it read or wrote. [`super::ScriptHost::run`] passes the run's
    /// output and errors through it. A backend whose API lives in another process cannot see
    /// them and keeps the default, which hides nothing.
    fn mask(&self, _run: &RunKey, text: &str) -> String {
        text.to_owned()
    }
}

impl ApiBackend for Api {
    fn concurrent_calls(&self) -> bool {
        true
    }

    fn end_run(&self, run: &RunKey) {
        self.secrets().forget_run(run);
    }

    fn mask(&self, run: &RunKey, text: &str) -> String {
        self.secrets().mask(run, text)
    }

    fn call_as<'a>(
        &'a self,
        request: Request,
        origin: &'a CallOrigin,
        cancel: &'a CancelToken,
    ) -> BackendFuture<'a, Value> {
        Box::pin(Api::call_as(self, request, origin, cancel))
    }

    fn list_vault<'a>(
        &'a self,
        grant: &'a dyn SecretGrant,
        cancel: &'a CancelToken,
    ) -> BackendFuture<'a, Value> {
        Box::pin(Api::list_vault(self, grant, cancel))
    }

    fn resolve_secret<'a>(
        &'a self,
        id: CredentialRef,
        grant: &'a dyn SecretGrant,
        origin: &'a CallOrigin,
        cancel: &'a CancelToken,
    ) -> BackendFuture<'a, Secret<String>> {
        Box::pin(Api::resolve_secret(self, id, grant, origin, cancel))
    }
}
