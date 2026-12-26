//! Runs against a running Transitus: in-process scripts forward every API call to the GUI's
//! own API over the local JSON-RPC API, and Python runs get their scoped tokens from the
//! GUI's authenticator through `rpc.issue_token`, so the GUI's store, policy, events and
//! session tree are the only ones involved.

use std::future::Future;
use std::pin::Pin;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError, mpsc};
use std::task::{Context, Poll};
use std::time::Duration;

use serde_json::{Value, json};
use tokio::runtime::Handle;
use tokio::sync::{Semaphore, SemaphorePermit};
use tokio::task::JoinHandle;
use transitus_core::logging::Secret;
use transitus_core::model::{CredentialRef, ScriptIdentity, ScriptSecretName};
use transitus_script::api::{
    ApiError, ApiVersion, CallOrigin, CancelToken, CredentialAccess, ErrorKind, Request, RunKey,
    SecretGrant, SecretValue, SendResult, TabAccess,
};
use transitus_script::host::{ApiBackend, BackendFuture, RunSecrets};
use transitus_script::python::{IssuedToken, TokenIssuer};
use transitus_script::rpc::protocol::{ISSUE_TOKEN, REVOKE_TOKEN, SET_ORIGIN};
use transitus_script::rpc::{
    Endpoint, RpcClient, RpcError, RpcErrorCode, RunClaims, Scope, TokenId,
};

use crate::exit::Failure;

/// The owner connections to a running Transitus, shared by the API forwarding and the token
/// issuer of one run. Calls run on the CLI's runtime over up to [`POOL_SIZE`]
/// connections at once, one call at a time on each; a call abandoned half-way (cancel,
/// timeout) drops its connection, which makes the server cancel it, and a later call connects
/// again. Each connection gets owner rights from the server for this process
/// (`rpc.owner_handoff`), after the client checked the server runs as the current user; the
/// CLI never holds the owner token.
///
/// Idle connections stay open for the whole run: the server forgets the secrets of the runs a
/// connection spoke for when it closes.
pub struct GuiConnection {
    endpoint: Endpoint,
    runtime: Handle,
    pool: LinkPool<Link>,
    lost: AtomicBool,
    /// The API the running Transitus serves.
    version: ApiVersion,
}

/// The API version from which a window knows `credentials:assign` and the vault entries an owner
/// connection may assign; an older one refuses the parameters.
const ASSIGNS_CREDENTIALS: ApiVersion = ApiVersion { major: 1, minor: 8 };

/// How many connections one run uses at once; the server accepts 16 for all its clients.
const POOL_SIZE: usize = 4;

/// Up to a fixed number of values in use at once, and the idle ones to reuse.
struct LinkPool<L> {
    idle: Mutex<Vec<L>>,
    permits: Semaphore,
}

/// The right to use one value of a [`LinkPool`]; dropping it without [`Lease::release`] drops
/// the value, so a failed one is never reused.
struct Lease<'a, L> {
    pool: &'a LinkPool<L>,
    _permit: SemaphorePermit<'a>,
}

impl<L> LinkPool<L> {
    fn new(size: usize, idle: Vec<L>) -> Self {
        Self {
            idle: Mutex::new(idle),
            permits: Semaphore::new(size),
        }
    }

    fn idle(&self) -> MutexGuard<'_, Vec<L>> {
        self.idle.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// Waits until fewer than the pool's size are in use; the idle value `prefer` likes best,
    /// or any, comes with the lease.
    async fn lease(&self, prefer: impl Fn(&L) -> bool) -> (Lease<'_, L>, Option<L>) {
        let permit = self
            .permits
            .acquire()
            .await
            .expect("the pool's semaphore is never closed");
        let mut idle = self.idle();
        let at = idle.iter().rposition(prefer).or(idle.len().checked_sub(1));
        let value = at.map(|at| idle.swap_remove(at));
        drop(idle);
        (
            Lease {
                pool: self,
                _permit: permit,
            },
            value,
        )
    }
}

impl<L> Lease<'_, L> {
    /// Puts `value` back to be used by the next lease.
    fn release(self, value: L) {
        self.pool.idle().push(value);
    }
}

/// One authenticated connection and the origin the server makes its calls as.
struct Link {
    client: RpcClient,
    origin: CallOrigin,
}

impl Link {
    /// A fresh connection: the server starts it as an anonymous, attended caller.
    fn new(client: RpcClient) -> Self {
        Self {
            client,
            origin: CallOrigin::anonymous(),
        }
    }

    /// Calls `method` as `origin`, telling the server first when the connection is not
    /// already made as it. A failure to say so fails the call: it never runs as another
    /// caller, in particular never as an attended one.
    async fn send(
        &mut self,
        method: &'static str,
        params: Value,
        origin: &CallOrigin,
        window: ApiVersion,
    ) -> Result<Value, RpcError> {
        if self.origin != *origin {
            self.client
                .call(SET_ORIGIN, Self::origin_params(origin, window))
                .await?;
            self.origin = origin.clone();
        }
        self.client.call(method, params).await
    }

    fn origin_params(origin: &CallOrigin, window: ApiVersion) -> Value {
        let mut params = json!({
            "label": RunClaims::clean_label(origin.label()),
            "attended": origin.attended(),
        });
        if let Some(run) = origin.run() {
            params["run"] = json!(run.as_str());
        }
        match origin.tab_access() {
            TabAccess::Any => params["any_tab"] = json!(true),
            TabAccess::Bound(tab) => params["tab"] = json!(tab),
            TabAccess::Unbound => {}
        }
        if origin.local_shells().allowed() {
            params["local_shells"] = json!(true);
        }
        if let Some(script) = claimed_script(origin.script(), origin.script_secrets()) {
            params["script"] = json!(script);
        }
        if !origin.script_secrets().is_empty() {
            params["secrets"] = json!(origin.script_secrets());
        }
        if window.supports(ASSIGNS_CREDENTIALS)
            && let CredentialAccess::Limited { entries, assign } = origin.credential_access()
        {
            if !entries.is_empty() {
                let most = entries.len().min(CallOrigin::MAX_CREDENTIALS);
                params["credentials"] = json!(entries[..most]);
            }
            if *assign {
                params["assign_credentials"] = json!(true);
            }
        }
        params
    }
}

impl GuiConnection {
    /// The connection to the Transitus serving `endpoint`, or `None` when nothing serves it.
    /// Owner rights are asked for only once a server of the current user answered.
    pub fn detect(
        endpoint: &Endpoint,
        runtime: &tokio::runtime::Runtime,
    ) -> Result<Option<Arc<Self>>, Failure> {
        let mut client = match runtime.block_on(RpcClient::open(endpoint)) {
            Ok(client) => client,
            Err(RpcError::NotRunning(_)) => return Ok(None),
            Err(err) => {
                return Err(Failure::connection(format!(
                    "Transitus seems to be running, but its local API cannot be used: {err}"
                )));
            }
        };
        runtime
            .block_on(client.take_owner())
            .map_err(|err| match err.code() {
                Some(RpcErrorCode::Unauthorized) => Failure::connection(format!(
                    "the running Transitus does not let this program act for you ({err}); run \
                     the transitus-cli installed with it, or pass --headless"
                )),
                _ => Failure::connection(format!(
                    "the running Transitus did not accept the connection: {err}"
                )),
            })?;
        let version = runtime
            .block_on(client.call("api.version", Value::Null))
            .map_err(|err| err.to_string())
            .and_then(|version| serde_json::from_value(version).map_err(|err| err.to_string()))
            .map_err(|err| {
                Failure::connection(format!(
                    "the running Transitus did not say which API it serves: {err}"
                ))
            })?;
        Ok(Some(Arc::new(Self {
            endpoint: endpoint.clone(),
            runtime: runtime.handle().clone(),
            pool: LinkPool::new(POOL_SIZE, vec![Link::new(client)]),
            lost: AtomicBool::new(false),
            version,
        })))
    }

    pub fn endpoint(&self) -> &Endpoint {
        &self.endpoint
    }

    /// Whether the connection failed during the run (the GUI closed or stopped accepting it).
    pub fn was_lost(&self) -> bool {
        self.lost.load(Ordering::SeqCst)
    }

    /// A further owner connection, asked for the same way as the first.
    async fn owner_client(endpoint: &Endpoint) -> Result<RpcClient, RpcError> {
        let mut client = RpcClient::open(endpoint).await?;
        client.take_owner().await?;
        Ok(client)
    }

    async fn call(
        self: Arc<Self>,
        method: &'static str,
        params: Value,
        origin: CallOrigin,
    ) -> Result<Value, ApiError> {
        let (lease, idle) = self.pool.lease(|link| link.origin == origin).await;
        let mut link = match idle {
            Some(link) => link,
            None => Link::new(
                Self::owner_client(&self.endpoint)
                    .await
                    .map_err(|err| self.lose(&err))?,
            ),
        };
        match link.send(method, params, &origin, self.version).await {
            Ok(result) => {
                lease.release(link);
                Ok(result)
            }
            // The server closes the connection after these.
            Err(err @ RpcError::Remote(_)) if err.code() == Some(RpcErrorCode::Unauthorized) => {
                Err(self.lose(&err))
            }
            Err(RpcError::Remote(fault)) => {
                lease.release(link);
                let kind = fault.kind().unwrap_or(ErrorKind::Unavailable);
                Err(ApiError::new(kind, fault.message))
            }
            Err(err) => Err(self.lose(&err)),
        }
    }

    fn lose(&self, err: &RpcError) -> ApiError {
        self.lost.store(true, Ordering::SeqCst);
        ApiError::new(
            ErrorKind::Unavailable,
            format!("the connection to the running Transitus failed: {err}"),
        )
    }

    /// `method` as `origin` until the answer comes or `cancel` fires. A call given up on is
    /// aborted, which drops its connection, so the server withdraws what it was showing.
    async fn call_until_cancelled(
        self: &Arc<Self>,
        method: &'static str,
        params: Value,
        origin: CallOrigin,
        cancel: &CancelToken,
    ) -> Result<Value, ApiError> {
        let call = Abandoning(
            self.runtime
                .spawn(self.clone().call(method, params, origin)),
        );
        tokio::select! {
            biased;
            () = cancel.cancelled() => Err(ApiError::new(ErrorKind::Cancelled, "cancelled")),
            result = call => result,
        }
    }

    /// [`GuiConnection::call_until_cancelled`] for a plain (non-async) thread: how a question
    /// is put to the user before the script starts.
    pub fn ask_blocking(
        self: &Arc<Self>,
        method: &'static str,
        params: Value,
        origin: CallOrigin,
        cancel: &CancelToken,
    ) -> Result<Value, ApiError> {
        self.runtime
            .block_on(self.call_until_cancelled(method, params, origin, cancel))
    }

    /// Runs `method` as the owner, unrestricted, and waits for it from a plain (non-async)
    /// thread.
    pub(crate) fn call_blocking(
        self: &Arc<Self>,
        method: &'static str,
        params: Value,
    ) -> Result<Value, ApiError> {
        let (tx, rx) = mpsc::sync_channel(1);
        let call = self.clone().call(method, params, CallOrigin::anonymous());
        self.runtime.spawn(async move {
            let _ = tx.send(call.await);
        });
        rx.recv().unwrap_or_else(|_| {
            Err(ApiError::new(
                ErrorKind::Unavailable,
                "the call to the running Transitus was abandoned",
            ))
        })
    }
}

/// The API of a running Transitus as the backend of in-process scripts. The script secret
/// values a run reads or writes pass through here, so they are watched here too and the run's
/// output in this process shows `<secret>` instead.
pub struct RemoteApi {
    gui: Arc<GuiConnection>,
    secrets: RunSecrets,
}

impl RemoteApi {
    pub fn new(gui: Arc<GuiConnection>) -> Self {
        Self {
            gui,
            secrets: RunSecrets::new(),
        }
    }

    /// Watches `value` for the run of `origin`, if it is one.
    fn watch(&self, origin: &CallOrigin, value: &str) -> Result<(), ApiError> {
        match origin.run() {
            Some(run) => self
                .secrets
                .watch(run, &SecretValue::new(Secret::new(value.to_owned()))),
            None => Ok(()),
        }
    }
}

impl ApiBackend for RemoteApi {
    fn end_run(&self, run: &RunKey) {
        self.secrets.forget_run(run);
    }

    fn mask(&self, run: &RunKey, text: &str) -> String {
        self.secrets.mask(run, text)
    }

    /// The origin travels on the connection (`rpc.set_origin`, sent before the call whenever
    /// the connection is not already made as it, such as after a reconnect), so the running
    /// Transitus never sees the call as anyone else's.
    fn call_as<'a>(
        &'a self,
        request: Request,
        origin: &'a CallOrigin,
        cancel: &'a CancelToken,
    ) -> BackendFuture<'a, Value> {
        Box::pin(async move {
            if let Request::SetScriptSecret(set) = &request {
                self.watch(origin, set.value.expose_secret())?;
            }
            let reads_secret = matches!(request, Request::GetScriptSecret(_));
            let method = request.method();
            let params = params_of(request)?;
            let result = self
                .gui
                .call_until_cancelled(method, params, origin.clone(), cancel)
                .await?;
            if reads_secret && let Some(read) = result.get("value").and_then(Value::as_str) {
                self.watch(origin, read)?;
            }
            Ok(current_result(method, result))
        })
    }

    fn resolve_secret<'a>(
        &'a self,
        _id: CredentialRef,
        _grant: &'a dyn SecretGrant,
        _origin: &'a CallOrigin,
        _cancel: &'a CancelToken,
    ) -> BackendFuture<'a, Secret<String>> {
        Box::pin(async {
            Err(ApiError::new(
                ErrorKind::Unavailable,
                "vault secrets never leave a running Transitus over its local API; run this \
                 script from the Transitus scripts panel instead",
            ))
        })
    }
}

/// What `method` answered, as this version describes it: a GUI older than API 1.2 answers
/// `tabs.send_text` and `tabs.send_keys` with null, which skipped nothing.
fn current_result(method: &str, result: Value) -> Value {
    match (method, result) {
        ("tabs.send_text" | "tabs.send_keys", Value::Null) => json!(SendResult::default()),
        (_, result) => result,
    }
}

/// The params of `request` as the JSON-RPC server reads them.
fn params_of(request: Request) -> Result<Value, ApiError> {
    match serde_json::to_value(request) {
        Ok(Value::Object(mut call)) => Ok(call.remove("params").unwrap_or(Value::Null)),
        Ok(_) => Ok(Value::Null),
        Err(err) => Err(ApiError::invalid(format!(
            "the request could not be encoded: {err}"
        ))),
    }
}

/// A call on the CLI's runtime that is aborted when the script stops waiting for it.
struct Abandoning(JoinHandle<Result<Value, ApiError>>);

impl Future for Abandoning {
    type Output = Result<Value, ApiError>;

    fn poll(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Self::Output> {
        Pin::new(&mut self.0).poll(cx).map(|joined| {
            joined.unwrap_or_else(|_| {
                Err(ApiError::new(
                    ErrorKind::Unavailable,
                    "the call to the running Transitus was abandoned",
                ))
            })
        })
    }
}

impl Drop for Abandoning {
    fn drop(&mut self) {
        self.0.abort();
    }
}

/// The script identity a run names to the running Transitus: only for the script secrets its
/// manifest lists, the one thing an identity gives a forwarded run there. A running Transitus
/// refuses an identity from an owner connection unless its user allowed that, so a run that lists
/// no secret never asks.
fn claimed_script<'a>(
    script: Option<&'a ScriptIdentity>,
    secrets: &[ScriptSecretName],
) -> Option<&'a ScriptIdentity> {
    script.filter(|_| !secrets.is_empty())
}

/// Issues the scoped tokens of Python runs from the running Transitus (`rpc.issue_token` over
/// an owner connection) and revokes them when the run ends.
pub struct RemoteIssuer(pub Arc<GuiConnection>);

impl TokenIssuer for RemoteIssuer {
    fn issue(
        &self,
        scopes: &[Scope],
        ttl: Duration,
        claims: &RunClaims,
    ) -> Result<IssuedToken, ApiError> {
        // An older window checks no assigned credential and refuses a scope it does not know.
        let known = self.0.version.supports(ASSIGNS_CREDENTIALS);
        let scopes: Vec<&Scope> = scopes
            .iter()
            .filter(|scope| known || **scope != Scope::CredentialsAssign)
            .collect();
        let mut params = json!({
            "scopes": scopes,
            "ttl_secs": ttl.as_secs().max(1),
            "label": claims.label,
            "attended": claims.attended,
            "run": claims.run.as_str(),
        });
        if let Some(tab) = claims.tab {
            params["tab"] = json!(tab);
        }
        if let Some(script) = claimed_script(claims.script.as_ref(), &claims.secrets) {
            params["script"] = json!(script);
        }
        if !claims.secrets.is_empty() {
            params["secrets"] = json!(claims.secrets);
        }
        let mut issued = self.0.call_blocking(ISSUE_TOKEN, params)?;
        let malformed = || ApiError::new(ErrorKind::Unavailable, "the issued token is malformed");
        let id: TokenId = serde_json::from_value(issued["id"].take()).map_err(|_| malformed())?;
        let Value::String(token) = issued["token"].take() else {
            return Err(malformed());
        };
        Ok(IssuedToken::new(id, Secret::new(token)))
    }

    fn revoke(&self, id: &TokenId) -> Result<(), ApiError> {
        self.0
            .call_blocking(REVOKE_TOKEN, json!({ "id": id }))
            .map(|_| ())
    }
}

#[cfg(test)]
mod tests;
