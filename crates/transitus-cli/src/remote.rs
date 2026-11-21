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
    ApiError, CallOrigin, CancelToken, ErrorKind, Request, RunKey, SecretGrant, SecretValue,
    SendResult, TabAccess,
};
use transitus_script::host::{ApiBackend, BackendFuture, RunSecrets};
use transitus_script::python::{IssuedToken, TokenIssuer};
use transitus_script::rpc::protocol::{ISSUE_TOKEN, REVOKE_TOKEN, SET_ORIGIN};
use transitus_script::rpc::{
    BearerToken, Endpoint, RpcClient, RpcError, RpcErrorCode, RunClaims, Scope, TokenId, TokenStore,
};

use crate::exit::Failure;

/// The owner-token connections to a running Transitus, shared by the API forwarding and the
/// token issuer of one run. Calls run on the CLI's runtime over up to [`POOL_SIZE`]
/// connections at once, one call at a time on each; a call abandoned half-way (cancel,
/// timeout) drops its connection, which makes the server cancel it, and a later call connects
/// again. The token never leaves this value except to the server, after the client checked
/// the server runs as the current user.
///
/// Idle connections stay open for the whole run: the server forgets the secrets of the runs a
/// connection spoke for when it closes.
pub struct GuiConnection {
    endpoint: Endpoint,
    token: BearerToken,
    runtime: Handle,
    pool: LinkPool<Link>,
    lost: AtomicBool,
}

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
    ) -> Result<Value, RpcError> {
        if self.origin != *origin {
            self.client
                .call(SET_ORIGIN, Self::origin_params(origin))
                .await?;
            self.origin = origin.clone();
        }
        self.client.call(method, params).await
    }

    fn origin_params(origin: &CallOrigin) -> Value {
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
        params
    }
}

impl GuiConnection {
    /// The connection to the Transitus serving `endpoint`, or `None` when nothing serves it.
    /// The owner token is read from `tokens` only once a server answered.
    pub fn detect(
        endpoint: &Endpoint,
        tokens: &dyn TokenStore,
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
        let token = BearerToken::load(tokens)
            .map_err(|err| {
                Failure::connection(format!(
                    "Transitus is running, but its API token cannot be read: {err}"
                ))
            })?
            .ok_or_else(|| {
                Failure::connection(
                    "Transitus is running, but its API token is not in the OS keyring of this \
                     user; run as the user who runs Transitus, or pass --headless",
                )
            })?;
        runtime
            .block_on(client.authenticate(token.expose()))
            .map_err(|err| match err.code() {
                Some(RpcErrorCode::Unauthorized) => Failure::connection(
                    "the running Transitus rejected the API token from the OS keyring",
                ),
                _ => Failure::connection(format!(
                    "the running Transitus did not accept the connection: {err}"
                )),
            })?;
        Ok(Some(Arc::new(Self {
            endpoint: endpoint.clone(),
            token,
            runtime: runtime.handle().clone(),
            pool: LinkPool::new(POOL_SIZE, vec![Link::new(client)]),
            lost: AtomicBool::new(false),
        })))
    }

    pub fn endpoint(&self) -> &Endpoint {
        &self.endpoint
    }

    /// Whether the connection failed during the run (the GUI closed, the token was rejected).
    pub fn was_lost(&self) -> bool {
        self.lost.load(Ordering::SeqCst)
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
                RpcClient::connect(&self.endpoint, self.token.expose())
                    .await
                    .map_err(|err| self.lose(&err))?,
            ),
        };
        match link.send(method, params, &origin).await {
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
/// refuses an identity from the owner token unless its user allowed that, so a run that lists
/// no secret never asks.
fn claimed_script<'a>(
    script: Option<&'a ScriptIdentity>,
    secrets: &[ScriptSecretName],
) -> Option<&'a ScriptIdentity> {
    script.filter(|_| !secrets.is_empty())
}

/// Issues the scoped tokens of Python runs from the running Transitus (`rpc.issue_token` with
/// the owner token) and revokes them when the run ends.
pub struct RemoteIssuer(pub Arc<GuiConnection>);

impl TokenIssuer for RemoteIssuer {
    fn issue(
        &self,
        scopes: &[Scope],
        ttl: Duration,
        claims: &RunClaims,
    ) -> Result<IssuedToken, ApiError> {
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
mod tests {
    use transitus_core::model::{ScriptIdentity, ScriptSecretName};
    use transitus_script::api::LocalShellAccess;

    use super::*;

    #[test]
    fn request_params_are_the_json_rpc_params() {
        let wait = Request::from_json(
            "tabs.wait_for",
            json!({ "tab": 3, "pattern": "$ ", "timeout_ms": 500 }),
        )
        .expect("request");
        let none = Request::from_json("tabs.list", Value::Null).expect("request");

        assert_eq!(
            params_of(wait).expect("params"),
            json!({ "tab": 3, "pattern": "$ ", "regex": false, "timeout_ms": 500 })
        );
        assert_eq!(params_of(none).expect("params"), json!({}));
    }

    #[test]
    fn a_send_answered_with_null_by_an_older_gui_skipped_nothing() {
        let sends = [
            Request::from_json("tabs.send_text", json!({ "tab": 1, "text": "x" })),
            Request::from_json("tabs.send_keys", json!({ "tab": 1, "keys": ["enter"] })),
        ]
        .map(|request| request.expect("request").method());

        for method in sends {
            assert_eq!(current_result(method, Value::Null), json!({ "skipped": 0 }));
            assert_eq!(
                current_result(method, json!({ "skipped": 2 })),
                json!({ "skipped": 2 })
            );
        }
        assert_eq!(current_result("tabs.disconnect", Value::Null), Value::Null);
    }

    struct Owner(String);

    impl TokenStore for Owner {
        fn load(&self) -> Result<Option<Secret<String>>, transitus_script::rpc::AuthError> {
            Ok(Some(Secret::new(self.0.clone())))
        }

        fn save(&self, _token: &str) -> Result<(), transitus_script::rpc::AuthError> {
            unreachable!("never written")
        }
    }

    /// A local API server over a headless store, as a running Transitus serves it, and the
    /// connection of the CLI to it.
    struct Served {
        runtime: tokio::runtime::Runtime,
        server: Option<transitus_script::rpc::RpcHandle>,
        endpoint: Endpoint,
        gui: Arc<GuiConnection>,
        auth: Arc<transitus_script::rpc::Authenticator>,
        _dir: tempfile::TempDir,
    }

    impl Served {
        fn start() -> Self {
            use transitus_script::api::Api;
            use transitus_script::rpc::{Authenticator, LocalApiState, RpcServer};

            let dir = tempfile::tempdir().expect("tempdir");
            let api = Api::open(
                dir.path(),
                transitus_core::settings::LockedFields::default(),
                Arc::new(crate::HeadlessHost::default()),
            )
            .expect("api");
            let owner = BearerToken::generate().expect("owner");
            let owner_text = owner.expose().to_owned();
            #[cfg(windows)]
            let endpoint = Endpoint::pipe(format!(
                r"\\.\pipe\transitus-cli-unit-{}",
                uuid::Uuid::new_v4().simple()
            ));
            #[cfg(unix)]
            let endpoint =
                Endpoint::in_runtime_dir(Some(dir.path().as_os_str())).expect("endpoint");
            let runtime = crate::runtime().expect("runtime");
            let auth = Arc::new(Authenticator::new(owner));
            let server = {
                let _entered = runtime.enter();
                RpcServer::new(Arc::new(api), auth.clone())
                    .start(LocalApiState::Enabled, &endpoint)
                    .expect("server")
            };
            let gui = GuiConnection::detect(&endpoint, &Owner(owner_text), &runtime)
                .expect("connected")
                .expect("found");
            Self {
                runtime,
                server: Some(server),
                endpoint,
                gui,
                auth,
                _dir: dir,
            }
        }

        /// `ui.confirm` without a default, as `origin` through the backend.
        fn ask(&self, origin: &CallOrigin) -> Result<Value, ApiError> {
            let request = Request::from_json("ui.confirm", json!({ "title": "Go?" })).expect("ui");
            let cancel = CancelToken::new();
            self.runtime
                .block_on(RemoteApi::new(self.gui.clone()).call_as(request, origin, &cancel))
        }
    }

    impl Drop for Served {
        fn drop(&mut self) {
            if let Some(server) = self.server.take() {
                self.runtime.block_on(server.shutdown());
            }
        }
    }

    #[test]
    fn the_issuer_gets_scoped_tokens_from_the_gui_and_revokes_them() {
        let served = Served::start();
        let (runtime, endpoint, gui) = (&served.runtime, &served.endpoint, &served.gui);
        let issuer = RemoteIssuer(gui.clone());
        let call = |token: &str, method: &str, params: Value| {
            runtime.block_on(async {
                RpcClient::connect(endpoint, token)
                    .await?
                    .call(method, params)
                    .await
            })
        };
        let claims = RunClaims::new("job.lua", true, transitus_script::api::RunKey::generate());

        let token = issuer
            .issue(&[Scope::SessionsRead], Duration::from_secs(60), &claims)
            .expect("issued");
        let listed = call(token.expose(), "folders.list", Value::Null);
        let denied = call(token.expose(), "folders.create", json!({ "name": "x" }));
        issuer.revoke(token.id()).expect("revoked");
        let after = call(token.expose(), "folders.list", Value::Null);

        assert_eq!(listed.expect("allowed scope"), json!([]));
        assert_eq!(
            denied.expect_err("other scope").code(),
            Some(RpcErrorCode::PermissionDenied)
        );
        assert!(after.is_err(), "a revoked token is refused");
        assert!(!gui.was_lost());
    }

    #[test]
    fn a_forwarded_run_is_unattended_for_the_gui_until_its_origin_says_otherwise() {
        let served = Served::start();
        let run = transitus_script::api::RunKey::generate();
        let unattended = CallOrigin::new("nightly.lua", false).with_run(run.clone());
        let attended = CallOrigin::new("nightly.lua", true).with_run(run);

        let first = served.ask(&unattended).expect_err("no default");
        // The headless server has no window; being asked at all is the attended answer.
        let second = served.ask(&attended).expect_err("no window");
        let third = served.ask(&unattended).expect_err("no default");

        assert!(first.message.contains("unattended"), "{first}");
        assert!(second.message.contains("no window"), "{second}");
        assert!(third.message.contains("unattended"), "{third}");
        assert!(!served.gui.was_lost());
    }

    #[test]
    fn a_new_connection_after_a_loss_is_made_as_the_runs_origin_before_its_first_call() {
        let served = Served::start();
        let origin = CallOrigin::new("nightly.lua", false);
        served.ask(&origin).expect_err("no default");

        // The connection is gone, as when the call that held it was abandoned.
        served.gui.pool.idle().clear();
        let after = served.ask(&origin).expect_err("no default");

        assert!(after.message.contains("unattended"), "{after}");
    }

    #[test]
    fn concurrent_calls_share_a_few_connections_each_made_as_the_runs_origin() {
        let served = Served::start();
        let origin = CallOrigin::new("nightly.lua", false);
        let calls = |count: usize| {
            served.runtime.block_on(async {
                let calls: Vec<_> = (0..count)
                    .map(|_| {
                        tokio::spawn(served.gui.clone().call(
                            "folders.list",
                            Value::Null,
                            origin.clone(),
                        ))
                    })
                    .collect();
                for call in calls {
                    assert_eq!(call.await.expect("joined").expect("listed"), json!([]));
                }
            });
        };

        calls(12);
        let after_burst = served.gui.pool.idle().len();
        calls(12);

        assert!((1..=POOL_SIZE).contains(&after_burst), "{after_burst}");
        assert!(served.gui.pool.idle().len() >= after_burst);
        assert!(served.gui.pool.idle().len() <= POOL_SIZE);
        assert!(
            served
                .gui
                .pool
                .idle()
                .iter()
                .all(|link| link.origin == origin),
            "every connection was made as the run before its first call"
        );
        assert!(!served.gui.was_lost());
    }

    #[tokio::test]
    async fn at_most_the_pool_size_leases_are_out_and_the_next_waits_for_a_release() {
        let pool = LinkPool::new(POOL_SIZE, Vec::<u32>::new());
        let mut leases = Vec::new();
        for _ in 0..POOL_SIZE {
            leases.push(pool.lease(|_| true).await.0);
        }

        let waiting = pool.lease(|_| true);
        tokio::pin!(waiting);
        let blocked = tokio::time::timeout(Duration::from_millis(50), &mut waiting).await;
        leases.pop().expect("a lease").release(7);
        let (_lease, reused) = tokio::time::timeout(Duration::from_secs(5), waiting)
            .await
            .expect("a release frees a permit");

        assert!(blocked.is_err(), "the fifth lease waited");
        assert_eq!(reused, Some(7));
    }

    #[tokio::test]
    async fn a_lease_dropped_without_release_frees_its_permit_and_loses_the_value() {
        let pool = LinkPool::new(1, vec![1_u32]);
        let (lease, taken) = pool.lease(|_| true).await;
        drop(lease);

        let (_lease, again) = pool.lease(|_| true).await;

        assert_eq!(taken, Some(1));
        assert_eq!(again, None, "the value was not put back");
    }

    #[tokio::test]
    async fn a_lease_prefers_the_value_that_fits_and_otherwise_takes_the_newest() {
        let pool = LinkPool::new(2, vec![1_u32, 2, 3]);

        let (fitting, first) = pool.lease(|value| *value == 2).await;
        let (_other, second) = pool.lease(|value| *value == 9).await;

        assert_eq!(first, Some(2));
        assert_eq!(second, Some(3));
        drop(fitting);
    }

    #[test]
    fn the_wire_label_is_always_one_the_server_accepts() {
        let long = format!("{}\n", "x".repeat(300));
        let params = Link::origin_params(&CallOrigin::new(long, false));

        let label = params["label"].as_str().expect("label");
        assert!(RunClaims::label_is_valid(label), "{label:?}");
        assert_eq!(params["attended"], json!(false));
        assert!(params.get("run").is_none());
    }

    impl Served {
        /// `tabs.send_text` on `tab` as `origin` through the backend.
        fn send(&self, tab: u64, origin: &CallOrigin) -> Result<Value, ApiError> {
            let request = Request::from_json("tabs.send_text", json!({ "tab": tab, "text": "x" }))
                .expect("send");
            let cancel = CancelToken::new();
            self.runtime
                .block_on(RemoteApi::new(self.gui.clone()).call_as(request, origin, &cancel))
        }
    }

    #[test]
    fn a_forwarded_run_reaches_only_the_tab_its_origin_is_bound_to() {
        let served = Served::start();
        let run = transitus_script::api::RunKey::generate();
        let origin = |access: TabAccess| {
            CallOrigin::new("nightly.lua", false)
                .with_run(run.clone())
                .with_tab_access(access)
        };
        let bound = origin(TabAccess::Bound(transitus_script::api::TabId(3)));
        let kind = |result: Result<Value, ApiError>| result.expect_err("refused").kind;

        // The headless host has no tabs: reaching it is `NotFound`, `TabGone` for the bound tab.
        assert_eq!(kind(served.send(4, &bound)), ErrorKind::TabOutOfScope);
        assert_eq!(kind(served.send(3, &bound)), ErrorKind::TabGone);
        assert_eq!(
            kind(served.send(3, &origin(TabAccess::Unbound))),
            ErrorKind::TabNotBound
        );
        assert_eq!(
            kind(served.send(4, &origin(TabAccess::Any))),
            ErrorKind::NotFound
        );
        assert_eq!(kind(served.send(4, &bound)), ErrorKind::TabOutOfScope);
        assert!(!served.gui.was_lost());
    }

    #[test]
    fn an_issued_token_carries_the_runs_tab_to_the_gui() {
        let served = Served::start();
        let issuer = RemoteIssuer(served.gui.clone());
        let claims = RunClaims::new("job.py", false, transitus_script::api::RunKey::generate())
            .with_tab(Some(transitus_script::api::TabId(3)));
        let token = issuer
            .issue(&[Scope::TabsWrite], Duration::from_secs(60), &claims)
            .expect("issued");
        let send = |tab: u64| {
            served.runtime.block_on(async {
                RpcClient::connect(&served.endpoint, token.expose())
                    .await?
                    .call("tabs.send_text", json!({ "tab": tab, "text": "x" }))
                    .await
            })
        };

        let other = send(4).expect_err("another tab");
        let own = send(3).expect_err("the headless host has no tabs");

        assert_eq!(other.code(), Some(RpcErrorCode::TabOutOfScope));
        assert_eq!(own.code(), Some(RpcErrorCode::TabGone));
    }

    #[test]
    fn the_wire_origin_says_which_tabs_the_run_may_reach() {
        let params = |access: TabAccess| {
            Link::origin_params(&CallOrigin::new("job.lua", false).with_tab_access(access))
        };

        let bound = params(TabAccess::Bound(transitus_script::api::TabId(7)));
        let any = params(TabAccess::Any);
        let unbound = params(TabAccess::Unbound);

        assert_eq!((&bound["tab"], bound.get("any_tab")), (&json!(7), None));
        assert_eq!((any.get("tab"), &any["any_tab"]), (None, &json!(true)));
        assert!(unbound.get("tab").is_none() && unbound.get("any_tab").is_none());
    }

    fn netbox_sync() -> (ScriptIdentity, ScriptSecretName) {
        (
            ScriptIdentity::parse("network/netbox_sync.lua").expect("identity"),
            ScriptSecretName::parse("netbox").expect("name"),
        )
    }

    #[test]
    fn the_wire_origin_names_the_script_only_for_the_secrets_it_lists() {
        let (script, name) = netbox_sync();
        let origin = CallOrigin::new("netbox_sync.lua", false);

        let plain = Link::origin_params(&origin);
        let identified = Link::origin_params(&origin.clone().with_script(Some(script.clone())));
        let scripted =
            Link::origin_params(&origin.with_script(Some(script)).with_script_secrets([name]));

        assert_eq!((plain.get("script"), plain.get("secrets")), (None, None));
        assert_eq!(
            (identified.get("script"), identified.get("secrets")),
            (None, None)
        );
        assert_eq!(scripted["script"], json!("network/netbox_sync.lua"));
        assert_eq!(scripted["secrets"], json!(["netbox"]));
    }

    /// The GUI side's answer to `secrets.get` of `netbox` as `origin`: past the API's checks
    /// it reaches the stand-in GUI's host, which has no vault.
    fn forwarded_secret_read(served: &Served, origin: &CallOrigin) -> ApiError {
        let request = Request::from_json("secrets.get", json!({ "name": "netbox" })).expect("get");
        served
            .runtime
            .block_on(RemoteApi::new(served.gui.clone()).call_as(
                request,
                origin,
                &CancelToken::new(),
            ))
            .expect_err("the stand-in GUI has no vault")
    }

    #[test]
    fn a_forwarded_script_secret_call_reaches_the_gui_as_the_run_of_its_script() {
        let served = Served::start();
        let (script, name) = netbox_sync();
        let run = CallOrigin::new("netbox_sync.lua", false)
            .with_run(transitus_script::api::RunKey::generate());

        let anonymous = forwarded_secret_read(&served, &run);
        let identified = run.clone().with_script(Some(script.clone()));
        let listed = identified.clone().with_script_secrets([name]);
        let refused = forwarded_secret_read(&served, &listed);
        let folders = Request::from_json("folders.list", Value::Null).expect("list");
        let standard = served
            .runtime
            .block_on(RemoteApi::new(served.gui.clone()).call_as(
                folders,
                &identified,
                &CancelToken::new(),
            ));
        served.auth.allow_owner_script_claims(true);
        let scripted = forwarded_secret_read(&served, &listed);

        assert_eq!(anonymous.kind, ErrorKind::PermissionDenied);
        assert_eq!(refused.kind, ErrorKind::PermissionDenied, "{refused:?}");
        assert!(refused.message.contains("act as a script"), "{refused:?}");
        standard.expect("a run that lists no secret names no script and is served");
        assert!(
            anonymous.message.contains("only a script run"),
            "{anonymous:?}"
        );
        assert_eq!(scripted.kind, ErrorKind::Unavailable, "{scripted:?}");
    }

    #[test]
    fn an_issued_token_carries_the_script_identity_and_the_listed_secrets_to_the_gui() {
        let served = Served::start();
        let issuer = RemoteIssuer(served.gui.clone());
        let (script, name) = netbox_sync();
        let read = |claims: &RunClaims| {
            let token = issuer
                .issue(&[Scope::SecretsRead], Duration::from_secs(60), claims)
                .expect("issued");
            served
                .runtime
                .block_on(async {
                    RpcClient::connect(&served.endpoint, token.expose())
                        .await?
                        .call("secrets.get", json!({ "name": "netbox" }))
                        .await
                })
                .expect_err("the stand-in GUI has no vault")
        };
        let claims = RunClaims::new("job.py", false, transitus_script::api::RunKey::generate());

        let anonymous = read(&claims);
        let listed = claims
            .clone()
            .with_script(Some(script.clone()))
            .with_secrets(vec![name]);
        let refused = issuer
            .issue(&[Scope::SecretsRead], Duration::from_secs(60), &listed)
            .expect_err("the GUI does not let the owner token name a script");
        let unlisted = read(&claims.with_script(Some(script)));
        served.auth.allow_owner_script_claims(true);
        let scripted = read(&listed);

        assert_eq!(anonymous.code(), Some(RpcErrorCode::PermissionDenied));
        assert_eq!(refused.kind, ErrorKind::PermissionDenied, "{refused:?}");
        assert_eq!(unlisted.code(), Some(RpcErrorCode::PermissionDenied));
        assert_eq!(
            scripted.code(),
            Some(RpcErrorCode::Unavailable),
            "{scripted}"
        );
    }

    #[test]
    fn the_wire_origin_says_whether_the_run_may_reach_local_shells() {
        let origin = CallOrigin::new("job.lua", false);
        let refused =
            Link::origin_params(&origin.clone().with_local_shells(LocalShellAccess::Refused));
        let allowed = Link::origin_params(&origin);

        assert_eq!(refused.get("local_shells"), None);
        assert_eq!(allowed["local_shells"], json!(true));
    }
}
