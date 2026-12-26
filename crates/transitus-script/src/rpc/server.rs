//! The transport-agnostic JSON-RPC server: per connection it authenticates, rate-limits,
//! checks scopes and dispatches to [`Api::call_as`]; the platform listener only hands it streams.

use std::collections::HashSet;
use std::fmt;
use std::sync::Arc;
use std::time::Duration;

use serde::Deserialize;
use serde_json::{Value, json};
use tokio::io::{
    AsyncBufRead, AsyncBufReadExt, AsyncRead, AsyncWrite, BufReader, ReadHalf, WriteHalf,
};
use tokio::sync::Semaphore;
use tokio::task::{JoinHandle, JoinSet};
use transitus_core::model::{CredentialRef, ScriptIdentity, ScriptSecretName};
use transitus_core::settings::{EffectiveSettings, LockedFields};
use zeroize::Zeroizing;

use super::auth::{
    Authenticator, Clock, Denial, MAX_LABEL_CHARS, OwnerHandoff, Principal, RateLimit, RunClaims,
    Scope, TokenBucket, TokenId,
};
use super::protocol::{self, Frame, Incoming, RpcErrorCode, RpcFault};
use super::redact::TokenRedactor;
use super::{Endpoint, Listener, RpcError, peer_process};
use crate::api::{
    Api, CallOrigin, CancelToken, CredentialAccess, LocalShellAccess, Request, RunKey, TabAccess,
    TabId,
};

/// Whether the local API may run, from the effective settings: the admin policy's
/// `local_api_enabled` wins over the user's (on by default).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum LocalApiState {
    Enabled,
    DisabledByUser,
    DisabledByPolicy,
}

impl LocalApiState {
    pub fn resolve(settings: &EffectiveSettings, locked: &LockedFields) -> Self {
        match (settings.local_api_enabled, locked.local_api_enabled) {
            (true, _) => Self::Enabled,
            (false, true) => Self::DisabledByPolicy,
            (false, false) => Self::DisabledByUser,
        }
    }

    pub fn is_enabled(self) -> bool {
        self == Self::Enabled
    }
}

impl fmt::Display for LocalApiState {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::Enabled => "the local API is enabled",
            Self::DisabledByUser => "the local API is turned off in the settings",
            Self::DisabledByPolicy => "the local API is turned off by the administrator policy",
        })
    }
}

/// Server limits. The defaults suit scripts driving a GUI: a bulk import of hundreds of
/// sessions fits the burst, a flood from one connection is cut to the sustained rate.
#[derive(Clone, Debug)]
pub struct RpcConfig {
    /// Longest request line accepted; a longer one closes the connection.
    pub max_request_bytes: usize,
    /// Connections served at once; more are told the server is busy.
    pub max_connections: usize,
    pub rate_limit: RateLimit,
    /// Time source of the rate limit.
    pub clock: Clock,
    /// How long a new connection may take to authenticate.
    pub auth_timeout: Duration,
}

impl Default for RpcConfig {
    fn default() -> Self {
        Self {
            max_request_bytes: 1024 * 1024,
            max_connections: 16,
            rate_limit: RateLimit::default(),
            clock: Clock::default(),
            auth_timeout: Duration::from_secs(10),
        }
    }
}

struct Shared {
    api: Arc<Api>,
    auth: Arc<Authenticator>,
    handoff: OwnerHandoff,
    config: RpcConfig,
    connections: Arc<Semaphore>,
}

/// The local JSON-RPC server over an [`Api`]. [`RpcServer::start`] binds the endpoint and serves
/// it on the current Tokio runtime until the returned handle is shut down or dropped.
pub struct RpcServer {
    api: Arc<Api>,
    auth: Arc<Authenticator>,
    handoff: OwnerHandoff,
    config: RpcConfig,
}

impl RpcServer {
    /// A server over `api`; `auth`'s scoped tokens end their runs in `api`'s secret store.
    pub fn new(api: Arc<Api>, auth: Arc<Authenticator>) -> Self {
        auth.forget_runs_in(api.secrets().clone());
        Self {
            api,
            auth,
            handoff: OwnerHandoff::default(),
            config: RpcConfig::default(),
        }
    }

    #[must_use]
    pub fn with_config(mut self, config: RpcConfig) -> Self {
        self.config = config;
        self
    }

    /// Which connecting processes `rpc.owner_handoff` makes owners; nobody by default.
    #[must_use]
    pub fn with_owner_handoff(mut self, handoff: OwnerHandoff) -> Self {
        self.handoff = handoff;
        self
    }

    /// Binds `endpoint` and starts serving. Fails without binding anything unless `state` is
    /// [`LocalApiState::Enabled`], and fails if another process already serves the endpoint.
    /// Must be called from within a Tokio runtime.
    pub fn start(self, state: LocalApiState, endpoint: &Endpoint) -> Result<RpcHandle, RpcError> {
        if !state.is_enabled() {
            return Err(RpcError::Disabled(state));
        }
        let listener = Listener::bind(endpoint)?;
        tracing::info!(%endpoint, "local API listening");
        let shared = Arc::new(Shared {
            connections: Arc::new(Semaphore::new(self.config.max_connections)),
            api: self.api,
            auth: self.auth,
            handoff: self.handoff,
            config: self.config,
        });
        let cancel = CancelToken::new();
        let task = tokio::spawn(accept_loop(listener, shared, cancel.clone()));
        Ok(RpcHandle {
            cancel,
            task: Some(task),
            endpoint: endpoint.clone(),
        })
    }
}

/// A running server. Dropping it stops the server without waiting; [`RpcHandle::shutdown`]
/// also waits until every connection has ended and the endpoint is released.
pub struct RpcHandle {
    cancel: CancelToken,
    task: Option<JoinHandle<()>>,
    endpoint: Endpoint,
}

impl RpcHandle {
    pub fn endpoint(&self) -> &Endpoint {
        &self.endpoint
    }

    pub async fn shutdown(mut self) {
        self.cancel.cancel();
        if let Some(task) = self.task.take() {
            let _ = task.await;
        }
    }
}

impl Drop for RpcHandle {
    fn drop(&mut self) {
        self.cancel.cancel();
    }
}

async fn accept_loop(mut listener: Listener, shared: Arc<Shared>, cancel: CancelToken) {
    let mut connections = JoinSet::new();
    loop {
        let accepted = tokio::select! {
            () = cancel.cancelled() => break,
            Some(_) = connections.join_next(), if !connections.is_empty() => continue,
            accepted = listener.accept() => accepted,
        };
        match accepted {
            Ok(stream) => {
                let peer = peer_process(&stream);
                connections.spawn(serve(stream, peer, shared.clone(), cancel.child()));
            }
            Err(err) => {
                tracing::warn!(%err, "local API: accepting a connection failed");
                tokio::time::sleep(Duration::from_millis(100)).await;
            }
        }
    }
    // Aborting is safe (calls in flight were cancelled with the server) and a client that stopped
    // reading cannot hold shutdown up.
    connections.shutdown().await;
    listener.close().await;
    tracing::info!("local API stopped");
}

async fn serve<S>(stream: S, peer: Option<u32>, shared: Arc<Shared>, cancel: CancelToken)
where
    S: AsyncRead + AsyncWrite + Send + 'static,
{
    let (read, writer) = tokio::io::split(stream);
    let mut connection = Connection {
        bucket: TokenBucket::new(shared.config.rate_limit, shared.config.clock.now()),
        reader: BufReader::new(read),
        writer,
        peer,
        principal: None,
        redactor: None,
        origin: CallOrigin::anonymous(),
        runs: HashSet::new(),
        cancel,
        shared,
    };
    let result = match connection.shared.connections.clone().try_acquire_owned() {
        Ok(_permit) => connection.run().await,
        Err(_) => connection.turn_away().await,
    };
    if let Err(err) = result {
        tracing::debug!(%err, "local API connection ended with an I/O error");
    }
}

/// Whether to keep reading from the connection after a request.
enum Flow {
    Continue,
    Close,
}

struct Connection<S> {
    shared: Arc<Shared>,
    reader: BufReader<ReadHalf<S>>,
    writer: WriteHalf<S>,
    /// The id of the connecting process, where the platform reports one.
    peer: Option<u32>,
    principal: Option<Principal>,
    /// Masks the token this connection authenticated with in the params of `run.*` calls.
    redactor: Option<TokenRedactor>,
    /// Who an owner connection's calls are made as; `rpc.set_origin` changes it.
    origin: CallOrigin,
    /// Every run an owner connection made calls as; their secrets go when it closes.
    runs: HashSet<RunKey>,
    bucket: TokenBucket,
    cancel: CancelToken,
}

/// However the connection ends, the runs it spoke for end with it.
impl<S> Drop for Connection<S> {
    fn drop(&mut self) {
        for run in &self.runs {
            self.shared.api.secrets().forget_run(run);
        }
    }
}

impl<S> Connection<S>
where
    S: AsyncRead + AsyncWrite + Send + 'static,
{
    async fn run(&mut self) -> std::io::Result<()> {
        loop {
            let max = self.shared.config.max_request_bytes;
            let read = protocol::read_frame(&mut self.reader, max);
            let frame = tokio::select! {
                () = self.cancel.cancelled() => return Ok(()),
                frame = read => frame?,
                () = tokio::time::sleep(self.shared.config.auth_timeout),
                    if self.principal.is_none() => {
                    tracing::debug!("local API: a connection did not authenticate in time");
                    return Ok(());
                }
            };
            // The line may carry the bearer token (`rpc.authenticate`); it is wiped on drop.
            let line = match frame {
                Frame::Line(line) => line,
                Frame::Closed => return Ok(()),
                Frame::TooLarge => {
                    let fault = RpcFault::new(
                        RpcErrorCode::RequestTooLarge,
                        format!("requests are limited to {max} bytes"),
                    );
                    return self.reply(Some(Value::Null), Err(fault)).await;
                }
            };
            if let Flow::Close = self.handle(&line).await? {
                return Ok(());
            }
        }
    }

    /// Answers the first request with [`RpcErrorCode::ServerBusy`] and closes. Waiting for the
    /// request (instead of closing at once) lets the client finish writing and read the answer.
    async fn turn_away(&mut self) -> std::io::Result<()> {
        let max = self.shared.config.max_request_bytes;
        let read = protocol::read_frame(&mut self.reader, max);
        let id = match tokio::time::timeout(self.shared.config.auth_timeout, read).await {
            Ok(Ok(Frame::Line(line))) => protocol::parse(&line)
                .map_or(Value::Null, |incoming| incoming.id.unwrap_or(Value::Null)),
            _ => Value::Null,
        };
        let busy = RpcFault::new(RpcErrorCode::ServerBusy, "too many connections");
        self.reply(Some(id), Err(busy)).await
    }

    async fn handle(&mut self, line: &[u8]) -> std::io::Result<Flow> {
        let incoming = match protocol::parse(line) {
            Ok(incoming) => incoming,
            Err((id, fault)) => {
                self.reply(Some(id), Err(fault)).await?;
                return Ok(self.close_unless_authenticated());
            }
        };
        if !self.bucket.try_take(self.shared.config.clock.now()) {
            let fault = RpcFault::new(RpcErrorCode::RateLimited, "too many requests, slow down");
            self.reply(incoming.id, Err(fault)).await?;
            return Ok(self.close_unless_authenticated());
        }
        let Some(principal) = self.principal.clone() else {
            return self.authenticate(incoming).await;
        };
        if self.shared.auth.authorize(&principal, None) == Err(Denial::Expired) {
            let fault = unauthorized("the token expired or was revoked");
            self.reply(incoming.id, Err(fault)).await?;
            return Ok(Flow::Close);
        }
        let Incoming { id, method, params } = incoming;
        let outcome = match method.as_str() {
            protocol::AUTHENTICATE => Err(RpcFault::new(
                RpcErrorCode::InvalidRequest,
                "the connection is already authenticated",
            )),
            protocol::ISSUE_TOKEN => self.issue_token(&principal, params),
            protocol::REVOKE_TOKEN => self.revoke_token(&principal, params),
            protocol::SET_ORIGIN => self.set_origin(&principal, params),
            _ => match self.call_api(&principal, &method, params).await {
                Some(outcome) => outcome,
                None => return Ok(Flow::Close),
            },
        };
        self.reply(id, outcome).await?;
        Ok(Flow::Continue)
    }

    fn close_unless_authenticated(&self) -> Flow {
        if self.principal.is_some() {
            Flow::Continue
        } else {
            Flow::Close
        }
    }

    async fn authenticate(&mut self, incoming: Incoming) -> std::io::Result<Flow> {
        if incoming.method == protocol::OWNER_HANDOFF {
            return self.hand_off(incoming.id).await;
        }
        if incoming.method != protocol::AUTHENTICATE {
            let fault = unauthorized("authenticate with rpc.authenticate first");
            self.reply(incoming.id, Err(fault)).await?;
            return Ok(Flow::Close);
        }
        let params = serde_json::from_value::<AuthenticateParams>(incoming.params).ok();
        let principal = params
            .as_ref()
            .and_then(|params| self.shared.auth.authenticate(&params.token));
        let Some(principal) = principal else {
            tracing::warn!("local API: rejected a connection with a missing or invalid token");
            self.reply(incoming.id, Err(unauthorized("invalid token")))
                .await?;
            return Ok(Flow::Close);
        };
        let scopes = self.shared.auth.scopes(&principal);
        self.principal = Some(principal);
        self.redactor = params.and_then(|params| TokenRedactor::new(params.token));
        self.reply(incoming.id, Ok(json!({ "scopes": scopes })))
            .await?;
        Ok(Flow::Continue)
    }

    /// Makes the connection an owner one without a token, if the connecting process may take
    /// owner rights ([`OwnerHandoff`]); otherwise refuses and closes.
    async fn hand_off(&mut self, id: Option<Value>) -> std::io::Result<Flow> {
        if !self.shared.handoff.admits(self.peer) {
            tracing::warn!(
                peer = ?self.peer,
                "local API: refused owner rights to a process that may not take them"
            );
            let fault = unauthorized(
                "only the transitus-cli installed with this Transitus may act as its owner",
            );
            self.reply(id, Err(fault)).await?;
            return Ok(Flow::Close);
        }
        let principal = Principal::Owner;
        let scopes = self.shared.auth.scopes(&principal);
        self.principal = Some(principal);
        self.reply(id, Ok(json!({ "scopes": scopes }))).await?;
        Ok(Flow::Continue)
    }

    fn issue_token(&self, principal: &Principal, params: Value) -> Result<Value, RpcFault> {
        #[derive(Deserialize)]
        #[serde(deny_unknown_fields)]
        struct Params {
            scopes: Vec<Scope>,
            ttl_secs: u64,
            #[serde(default)]
            label: String,
            #[serde(default = "attended_by_default")]
            attended: bool,
            run: Option<String>,
            /// The tab the token's run is bound to; without it the run is bound to no tab
            /// unless `scopes` holds `tabs:any`.
            tab: Option<TabId>,
            /// The identity of the script the run is for; without it the run reads no script
            /// secret.
            script: Option<ScriptIdentity>,
            /// The script secret names the script's manifest lists.
            #[serde(default)]
            secrets: Vec<ScriptSecretName>,
        }

        owner_only(principal, "scoped tokens")?;
        let params: Params = from_params(params)?;
        let ttl = Duration::from_secs(params.ttl_secs);
        self.admit_script_claim(params.script.as_ref())?;
        check_label(&params.label)?;
        check_secrets(&params.secrets)?;
        let run = match params.run {
            Some(text) => parse_run(&text)?,
            None => RunKey::generate(),
        };
        let claims = RunClaims::new(&params.label, params.attended, run)
            .with_tab(params.tab)
            .with_script(params.script)
            .with_secrets(params.secrets);
        let token = self
            .shared
            .auth
            .issue_scoped_for(&params.scopes, ttl, claims)
            .map_err(|err| RpcFault::new(RpcErrorCode::InvalidParams, err.to_string()))?;
        Ok(json!({
            "id": token.id(),
            "token": token.expose(),
            "expires_in_secs": token.expires_in().as_secs(),
        }))
    }

    fn revoke_token(&self, principal: &Principal, params: Value) -> Result<Value, RpcFault> {
        #[derive(Deserialize)]
        #[serde(deny_unknown_fields)]
        struct Params {
            id: TokenId,
        }

        owner_only(principal, "scoped tokens")?;
        let params: Params = from_params(params)?;
        self.shared.auth.revoke(&params.id);
        Ok(Value::Null)
    }

    fn set_origin(&mut self, principal: &Principal, params: Value) -> Result<Value, RpcFault> {
        #[derive(Deserialize)]
        #[serde(deny_unknown_fields)]
        struct Params {
            label: String,
            attended: bool,
            run: Option<String>,
            /// The tab the run is bound to.
            tab: Option<TabId>,
            /// The run may act on every tab (its manifest holds `tabs:any`); without it and
            /// without `tab` the run is bound to no tab.
            #[serde(default)]
            any_tab: bool,
            /// The run may open, type into and run commands in local shells (its manifest holds
            /// `tabs:local`); without it every call reaching one is refused.
            #[serde(default)]
            local_shells: bool,
            /// The identity of the script the run is for; without it the run reads no script
            /// secret.
            script: Option<ScriptIdentity>,
            /// The script secret names the script's manifest lists.
            #[serde(default)]
            secrets: Vec<ScriptSecretName>,
            /// The vault entries the run may make the login of what it saves (its manifest's
            /// `vault` list).
            #[serde(default)]
            credentials: Vec<CredentialRef>,
            /// The run may assign every vault entry (its manifest holds `credentials:assign`).
            #[serde(default)]
            assign_credentials: bool,
        }

        owner_only(principal, "the origin of a connection")?;
        let params: Params = from_params(params)?;
        self.admit_script_claim(params.script.as_ref())?;
        check_label(&params.label)?;
        check_secrets(&params.secrets)?;
        if params.credentials.len() > CallOrigin::MAX_CREDENTIALS {
            return Err(RpcFault::new(
                RpcErrorCode::InvalidParams,
                format!(
                    "credentials holds more than {} entries",
                    CallOrigin::MAX_CREDENTIALS
                ),
            ));
        }
        if params.any_tab && params.tab.is_some() {
            return Err(RpcFault::new(
                RpcErrorCode::InvalidParams,
                "tab and any_tab cannot be combined",
            ));
        }
        let mut origin = CallOrigin::new(params.label, params.attended)
            .with_tab_access(TabAccess::for_run(params.any_tab, params.tab))
            .with_local_shells(LocalShellAccess::for_run(params.local_shells))
            .with_credential_access(CredentialAccess::limited(
                params.credentials,
                params.assign_credentials,
            ))
            .with_script(params.script)
            .with_script_secrets(params.secrets);
        if let Some(text) = params.run {
            let run = parse_run(&text)?;
            self.runs.insert(run.clone());
            origin = origin.with_run(run);
        }
        self.origin = origin;
        Ok(Value::Null)
    }

    /// Refuses the script identity an owner connection names unless the user allowed such
    /// claims ([`Authenticator::allow_owner_script_claims`]): with one, whoever gets owner
    /// rights reads the script secrets of any script.
    fn admit_script_claim(&self, script: Option<&ScriptIdentity>) -> Result<(), RpcFault> {
        if script.is_none() || self.shared.auth.owner_script_claims_allowed() {
            return Ok(());
        }
        Err(RpcFault::new(
            RpcErrorCode::PermissionDenied,
            "this Transitus does not let a forwarded run act as a script, which reading script \
             secrets needs; turn on Settings - Automation - Forwarded script secrets, or run \
             the script from the Scripts panel or with transitus-cli --headless",
        ))
    }

    /// Runs an API method off the async workers (store operations do blocking file I/O),
    /// cancelling it if the client disconnects. `None` when the client went away.
    async fn call_api(
        &mut self,
        principal: &Principal,
        method: &str,
        mut params: Value,
    ) -> Option<Result<Value, RpcFault>> {
        if method.starts_with("rpc.") {
            let fault = RpcFault::new(
                RpcErrorCode::MethodNotFound,
                format!("no method `{method}`"),
            );
            return Some(Err(fault));
        }
        if method.starts_with("run.")
            && let Some(redactor) = &self.redactor
        {
            redactor.scrub(&mut params);
        }
        let request = match Request::from_json(method, params) {
            Ok(request) => request,
            Err(err) => return Some(Err(err.into())),
        };
        let needed = Scope::required_for(&request);
        if let Err(denial) = self.shared.auth.authorize(principal, needed) {
            let message = match denial {
                Denial::MissingScope(scope) => format!("the token lacks the `{scope}` scope"),
                Denial::Expired => "the token expired or was revoked".to_owned(),
            };
            return Some(Err(RpcFault::new(RpcErrorCode::PermissionDenied, message)));
        }
        let origin = match principal {
            Principal::Owner => self.origin.clone(),
            Principal::Scoped(_) => match self.shared.auth.origin_of(principal) {
                Some(origin) => origin,
                None => return Some(Err(unauthorized("the token expired or was revoked"))),
            },
        };
        tracing::debug!(method = request.method(), "local API call");
        let cancel = self.cancel.child();
        let api = self.shared.api.clone();
        let runtime = tokio::runtime::Handle::current();
        let token = cancel.clone();
        let task = tokio::task::spawn_blocking(move || {
            runtime.block_on(async move { api.call_as(request, &origin, &token).await })
        });
        tokio::select! {
            joined = task => Some(match joined {
                Ok(result) => result.map_err(RpcFault::from),
                Err(_) => Err(RpcFault::new(RpcErrorCode::InternalError, "the call failed")),
            }),
            () = peer_closed(&mut self.reader) => {
                cancel.cancel();
                None
            }
        }
    }

    async fn reply(
        &mut self,
        id: Option<Value>,
        outcome: Result<Value, RpcFault>,
    ) -> std::io::Result<()> {
        let Some(id) = id else {
            return Ok(());
        };
        protocol::write_frame(&mut self.writer, &protocol::response(id, outcome)).await
    }
}

/// Completes when the peer closes its side; never when it sends more (left buffered).
async fn peer_closed<R: AsyncBufRead + Unpin>(reader: &mut R) {
    match reader.fill_buf().await {
        Ok(buffer) if !buffer.is_empty() => std::future::pending().await,
        _ => {}
    }
}

/// The params of `rpc.authenticate`. The bearer token is moved straight out of the parsed
/// request into a buffer that is wiped when dropped; `Debug` never shows it.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct AuthenticateParams {
    #[serde(deserialize_with = "zeroizing_string")]
    token: Zeroizing<String>,
}

impl fmt::Debug for AuthenticateParams {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("AuthenticateParams")
            .field("token", &"[REDACTED]")
            .finish()
    }
}

fn zeroizing_string<'de, D>(deserializer: D) -> Result<Zeroizing<String>, D::Error>
where
    D: serde::Deserializer<'de>,
{
    String::deserialize(deserializer).map(Zeroizing::new)
}

fn owner_only(principal: &Principal, what: &str) -> Result<(), RpcFault> {
    match principal {
        Principal::Owner => Ok(()),
        Principal::Scoped(_) => Err(RpcFault::new(
            RpcErrorCode::PermissionDenied,
            format!("only the bearer token may manage {what}"),
        )),
    }
}

fn attended_by_default() -> bool {
    true
}

fn check_label(label: &str) -> Result<(), RpcFault> {
    if RunClaims::label_is_valid(label) {
        return Ok(());
    }
    Err(RpcFault::new(
        RpcErrorCode::InvalidParams,
        format!("label must be plain text of at most {MAX_LABEL_CHARS} characters"),
    ))
}

fn check_secrets(names: &[ScriptSecretName]) -> Result<(), RpcFault> {
    if names.len() <= CallOrigin::MAX_SCRIPT_SECRETS {
        return Ok(());
    }
    Err(RpcFault::new(
        RpcErrorCode::InvalidParams,
        format!(
            "secrets may list at most {} names",
            CallOrigin::MAX_SCRIPT_SECRETS
        ),
    ))
}

fn parse_run(text: &str) -> Result<RunKey, RpcFault> {
    RunKey::parse(text).ok_or_else(|| {
        RpcFault::new(
            RpcErrorCode::InvalidParams,
            "run must be 32 hexadecimal digits",
        )
    })
}

fn from_params<T: serde::de::DeserializeOwned>(params: Value) -> Result<T, RpcFault> {
    serde_json::from_value(params).map_err(|err| {
        RpcFault::new(
            RpcErrorCode::InvalidParams,
            format!("invalid params: {err}"),
        )
    })
}

fn unauthorized(message: &str) -> RpcFault {
    RpcFault::new(RpcErrorCode::Unauthorized, message)
}

#[cfg(test)]
mod tests {
    use transitus_core::settings::{AdminPolicy, UserSettings, resolve_settings};

    use super::*;

    fn state(policy: Option<bool>, user: bool) -> LocalApiState {
        let policy = AdminPolicy {
            local_api_enabled: policy,
            ..AdminPolicy::default()
        };
        let user = UserSettings {
            local_api_enabled: user,
            ..UserSettings::default()
        };
        let (effective, locked) = resolve_settings(&policy, Some(&user), &UserSettings::default());
        LocalApiState::resolve(&effective, &locked)
    }

    #[test]
    fn the_admin_policy_decides_over_the_user_setting() {
        assert_eq!(state(None, true), LocalApiState::Enabled);
        assert_eq!(state(None, false), LocalApiState::DisabledByUser);
        assert_eq!(state(Some(false), true), LocalApiState::DisabledByPolicy);
        assert_eq!(state(Some(true), false), LocalApiState::Enabled);
    }

    #[test]
    fn the_authenticate_token_is_zeroizing_and_never_shows_up_in_debug_output() {
        fn assert_zeroize_on_drop<T: zeroize::ZeroizeOnDrop>(_: &T) {}
        let params: AuthenticateParams =
            serde_json::from_value(json!({ "token": "bearer-secret" })).expect("params");
        assert_zeroize_on_drop(&params.token);
        assert_eq!(params.token.as_str(), "bearer-secret");
        let printed = format!("{params:?}");
        assert!(!printed.contains("bearer-secret"), "{printed}");

        assert!(
            serde_json::from_value::<AuthenticateParams>(json!({ "token": 1 })).is_err(),
            "a non-string token is refused"
        );
        assert!(
            serde_json::from_value::<AuthenticateParams>(json!({ "token": "t", "extra": 1 }))
                .is_err(),
            "unknown fields are refused"
        );
    }

    #[test]
    fn with_no_settings_at_all_the_api_is_enabled() {
        let default = UserSettings::default();
        let (effective, locked) = resolve_settings(&AdminPolicy::default(), None, &default);

        assert!(LocalApiState::resolve(&effective, &locked).is_enabled());
    }
}
