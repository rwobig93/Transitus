//! The local JSON-RPC API end to end over the real transport of the platform (named pipe on
//! Windows, Unix socket elsewhere) with a fake GUI host. Each security control has a test that
//! fails if the control regresses.

use std::path::Path;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use serde_json::{Value, json};
use tempfile::TempDir;
use transitus_core::broadcast::SendTarget;
use transitus_core::logging::Secret;
use transitus_core::model::{
    ButtonBarId, CredentialRef, ScriptIdentity, ScriptSecretName, SessionId,
};
use transitus_core::settings::{AdminPolicy, LockedFields, UserSettings, resolve_settings};
use transitus_script::api::{
    Api, ApiError, ApiVersion, BroadcastCaller, CallOrigin, CredentialAccess, ErrorKind, Host,
    HostFuture, LocalShellAccess, ReadTextSpec, RunKey, RunUpdate, ScreenText, SecretHandle,
    SecretValue, SendResult, TabAccess, TabId, TabInfo, TextPage, UiAnswer, UiPrompt, WaitMatch,
    WaitPattern,
};
use transitus_script::rpc::{
    Authenticator, BearerToken, Clock, Endpoint, LocalApiState, OwnerHandoff, RateLimit, RpcClient,
    RpcConfig, RpcError, RpcErrorCode, RpcHandle, RpcServer, Scope,
};

/// Sets its flag when dropped, to see a host operation being abandoned.
struct DropFlag(Arc<AtomicBool>);

impl Drop for DropFlag {
    fn drop(&mut self) {
        self.0.store(true, Ordering::SeqCst);
    }
}

/// Counts sends; `wait_for` never matches and flags when it starts and when it is dropped.
#[derive(Default)]
struct FakeHost {
    sends: AtomicUsize,
    /// The tab of every send, in order.
    sent_to: Mutex<Vec<u64>>,
    wait_started: AtomicBool,
    wait_dropped: Arc<AtomicBool>,
    /// The origin of every prompt that reached the host; each is confirmed.
    prompts: Mutex<Vec<CallOrigin>>,
    /// The progress and results that reached the host, by run.
    run_updates: Mutex<Vec<(RunKey, RunUpdate)>>,
    /// The bytes of every send, in order.
    sent_bytes: Mutex<Vec<Vec<u8>>>,
    /// The script and name of every script secret read that reached the host. Every script may
    /// read `netbox`, which holds [`SCRIPT_SECRET`]; no other secret exists.
    secret_reads: Mutex<Vec<(String, String)>>,
}

/// The value of the fake host's one script secret, `netbox`.
const SCRIPT_SECRET: &str = "nbt_rpc-fixture-token";

impl Host for FakeHost {
    fn tabs(&self) -> HostFuture<'_, Vec<TabInfo>> {
        Box::pin(async { Ok(Vec::new()) })
    }

    fn connect(&self, _session: SessionId) -> HostFuture<'_, TabInfo> {
        Box::pin(async { Err(ApiError::new(ErrorKind::Unavailable, "no GUI")) })
    }

    fn disconnect(&self, _tab: TabId) -> HostFuture<'_, ()> {
        Box::pin(async { Ok(()) })
    }

    fn send(&self, tab: TabId, bytes: Vec<u8>) -> HostFuture<'_, SendResult> {
        self.sends.fetch_add(1, Ordering::SeqCst);
        self.sent_to.lock().expect("lock").push(tab.0);
        self.sent_bytes.lock().expect("lock").push(bytes);
        Box::pin(async { Ok(SendResult::default()) })
    }

    fn read_screen(&self, _tab: TabId) -> HostFuture<'_, ScreenText> {
        Box::pin(async { Err(ApiError::not_found("no tab")) })
    }

    fn read_scrollback(&self, _tab: TabId, _lines: u32) -> HostFuture<'_, Vec<String>> {
        Box::pin(async { Ok(Vec::new()) })
    }

    fn read_text(&self, _tab: TabId, _spec: ReadTextSpec) -> HostFuture<'_, TextPage> {
        Box::pin(async {
            Ok(TextPage {
                lines: vec!["$ ".into()],
                first_line: 0,
                next_line: 1,
                oldest_line: 0,
                lost_lines: 0,
                truncated: false,
            })
        })
    }

    fn wait_for(&self, _tab: TabId, _pattern: WaitPattern) -> HostFuture<'_, WaitMatch> {
        self.wait_started.store(true, Ordering::SeqCst);
        let flag = DropFlag(self.wait_dropped.clone());
        Box::pin(async move {
            let _flag = flag;
            std::future::pending().await
        })
    }

    fn broadcast(
        &self,
        _target: SendTarget<TabId>,
        _bytes: Vec<u8>,
        _caller: BroadcastCaller,
    ) -> HostFuture<'_, Vec<TabId>> {
        Box::pin(async { Ok(Vec::new()) })
    }

    fn invoke_button(&self, _tab: TabId, _bar: ButtonBarId, _index: u32) -> HostFuture<'_, ()> {
        Box::pin(async { Ok(()) })
    }

    fn vault_entries(&self) -> HostFuture<'_, Vec<CredentialRef>> {
        Box::pin(async { Ok(Vec::new()) })
    }

    fn vault_usernames(
        &self,
        _ids: Vec<CredentialRef>,
    ) -> HostFuture<'_, std::collections::HashMap<CredentialRef, String>> {
        Box::pin(async { Ok(Default::default()) })
    }

    fn resolve_password(
        &self,
        _origin: CallOrigin,
        _id: CredentialRef,
    ) -> HostFuture<'_, Secret<String>> {
        Box::pin(async { Err(ApiError::denied("never over RPC")) })
    }

    fn script_secret(
        &self,
        _origin: CallOrigin,
        script: ScriptIdentity,
        name: ScriptSecretName,
    ) -> HostFuture<'_, Secret<String>> {
        self.secret_reads
            .lock()
            .expect("lock")
            .push((script.to_string(), name.to_string()));
        let found = name.as_str() == "netbox";
        Box::pin(async move {
            if found {
                Ok(Secret::new(SCRIPT_SECRET.to_owned()))
            } else {
                Err(ApiError::not_found("missing"))
            }
        })
    }

    fn ui(&self, origin: CallOrigin, prompt: UiPrompt) -> HostFuture<'_, UiAnswer> {
        self.prompts.lock().expect("lock").push(origin);
        let answer = match prompt {
            UiPrompt::Secret(_) => UiAnswer::Secret(SecretValue::new(Secret::new(TYPED.into()))),
            _ => UiAnswer::Confirm(true),
        };
        Box::pin(async { Ok(answer) })
    }

    fn run_update(&self, run: RunKey, update: RunUpdate) -> HostFuture<'_, ()> {
        self.run_updates.lock().expect("lock").push((run, update));
        Box::pin(async { Ok(()) })
    }
}

/// A started server with its data and runtime directories.
struct Fixture {
    _data: TempDir,
    runtime: TempDir,
    endpoint: Endpoint,
    handle: Option<RpcHandle>,
    owner: String,
    auth: Arc<Authenticator>,
    host: Arc<FakeHost>,
    api: Arc<Api>,
}

impl Fixture {
    fn start(config: RpcConfig) -> Self {
        let data = tempfile::tempdir().expect("data dir");
        let runtime = tempfile::tempdir().expect("runtime dir");
        let host = Arc::new(FakeHost::default());
        let api =
            Arc::new(Api::open(data.path(), LockedFields::default(), host.clone()).expect("api"));
        let owner = BearerToken::generate().expect("token");
        let owner_text = owner.expose().to_owned();
        let auth = Arc::new(Authenticator::new(owner));
        let endpoint = endpoint_in(runtime.path());
        let handle = RpcServer::new(api.clone(), auth.clone())
            .with_config(config)
            .start(LocalApiState::Enabled, &endpoint)
            .expect("start");
        Self {
            _data: data,
            runtime,
            endpoint,
            handle: Some(handle),
            owner: owner_text,
            auth,
            host,
            api,
        }
    }

    async fn owner(&self) -> RpcClient {
        RpcClient::connect(&self.endpoint, &self.owner)
            .await
            .expect("owner connects")
    }

    /// What the store holds, read with the owner token.
    async fn folder_count(&self) -> usize {
        let folders = self
            .owner()
            .await
            .call("folders.list", Value::Null)
            .await
            .expect("list");
        folders.as_array().expect("array").len()
    }
}

#[cfg(windows)]
fn endpoint_in(runtime: &Path) -> Endpoint {
    let unique = runtime.file_name().expect("name").to_string_lossy();
    Endpoint::pipe(format!(r"\\.\pipe\transitus-test-{unique}"))
}

#[cfg(unix)]
fn endpoint_in(runtime: &Path) -> Endpoint {
    Endpoint::in_runtime_dir(Some(runtime.as_os_str())).expect("endpoint")
}

fn code(result: Result<Value, RpcError>) -> RpcErrorCode {
    match result {
        Err(err) => err
            .code()
            .unwrap_or_else(|| panic!("not a server error: {err}")),
        Ok(value) => panic!("expected an error, got {value}"),
    }
}

/// After the server closed the connection the next call fails without an answer.
async fn assert_closed(client: &mut RpcClient) {
    match client.call("api.version", Value::Null).await {
        Err(RpcError::Closed | RpcError::Io(_)) => {}
        other => panic!("the connection should be closed, got {other:?}"),
    }
}

fn ssh_session(folder: &Value, name: &str) -> Value {
    json!({
        "name": name,
        "folder": folder,
        "protocol": {
            "protocol": "Ssh", "host": "10.0.0.1", "port": 22, "auth_method": "Password",
            "algorithm_profile": null, "credential": null, "proxy": null
        }
    })
}

/// A keepalive profile as a caller sends it; the API assigns the id.
fn keepalive_profile(name: &str) -> Value {
    json!({
        "kind": "keepalive", "id": "00000000-0000-0000-0000-000000000000", "name": name,
        "schema_version": 1, "protocol_keepalive": { "secs": 30, "nanos": 0 },
    })
}

#[tokio::test(flavor = "multi_thread")]
async fn the_owner_drives_the_api_over_the_real_transport() {
    let f = Fixture::start(RpcConfig::default());
    let mut client = RpcClient::open(&f.endpoint).await.expect("open");

    let scopes = client.authenticate(&f.owner).await.expect("authenticate");
    let version = client
        .call("api.version", Value::Null)
        .await
        .expect("version");
    let folder = client
        .call("folders.create", json!({ "name": "Lab" }))
        .await
        .expect("folder");
    client
        .call("sessions.create", ssh_session(&folder["id"], "core-sw1"))
        .await
        .expect("session");
    let sessions = client
        .call("sessions.list", Value::Null)
        .await
        .expect("list");

    assert_eq!(scopes, Scope::ALL.to_vec());
    assert_eq!(version, json!(ApiVersion::CURRENT));
    assert_eq!(sessions[0]["name"], "core-sw1");
    assert_eq!(
        f.api.store().sessions(None).expect("store").len(),
        1,
        "the change is in the GUI's store"
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn requests_without_a_valid_token_never_reach_the_api() {
    let f = Fixture::start(RpcConfig::default());

    let mut anonymous = RpcClient::open(&f.endpoint).await.expect("open");
    let create = anonymous
        .call("folders.create", json!({ "name": "x" }))
        .await;
    assert_eq!(code(create), RpcErrorCode::Unauthorized);
    assert_closed(&mut anonymous).await;

    let mut sender = RpcClient::open(&f.endpoint).await.expect("open");
    let send = sender
        .call("tabs.send_text", json!({ "tab": 1, "text": "rm -rf /\r" }))
        .await;
    assert_eq!(code(send), RpcErrorCode::Unauthorized);

    let mut wrong = RpcClient::open(&f.endpoint).await.expect("open");
    let mut guess = f.owner.clone().into_bytes();
    guess[0] = if guess[0] == b'a' { b'b' } else { b'a' };
    let guess = String::from_utf8(guess).expect("utf8");
    let err = wrong.authenticate(&guess).await.expect_err("wrong token");
    assert_eq!(err.code(), Some(RpcErrorCode::Unauthorized));
    assert_closed(&mut wrong).await;

    let mut empty = RpcClient::open(&f.endpoint).await.expect("open");
    let missing = empty.call("rpc.authenticate", json!({})).await;
    assert_eq!(code(missing), RpcErrorCode::Unauthorized);

    assert_eq!(f.host.sends.load(Ordering::SeqCst), 0);
    assert_eq!(f.folder_count().await, 0, "nothing was executed");
}

#[tokio::test(flavor = "multi_thread")]
async fn an_oversized_request_is_refused_and_the_server_keeps_serving() {
    let f = Fixture::start(RpcConfig {
        max_request_bytes: 1024,
        ..RpcConfig::default()
    });
    let mut client = f.owner().await;

    let huge = client
        .call("folders.create", json!({ "name": "x".repeat(4096) }))
        .await;

    assert_eq!(code(huge), RpcErrorCode::RequestTooLarge);
    assert_closed(&mut client).await;
    assert_eq!(f.folder_count().await, 0);
}

/// A clock that only moves when told to, so the rate limit never sees real elapsed time.
#[derive(Clone)]
struct ManualClock {
    base: Instant,
    offset: Arc<Mutex<Duration>>,
}

impl ManualClock {
    fn new() -> Self {
        Self {
            base: Instant::now(),
            offset: Arc::new(Mutex::new(Duration::ZERO)),
        }
    }

    fn clock(&self) -> Clock {
        let this = self.clone();
        Clock::from_fn(move || this.base + *this.offset.lock().expect("offset"))
    }

    fn advance(&self, by: Duration) {
        *self.offset.lock().expect("offset") += by;
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn a_flooding_connection_is_rate_limited_without_blocking_others() {
    let time = ManualClock::new();
    let f = Fixture::start(RpcConfig {
        rate_limit: RateLimit {
            per_second: 1,
            burst: 3,
        },
        clock: time.clock(),
        ..RpcConfig::default()
    });
    let mut flooder = f.owner().await;

    flooder.call("api.version", Value::Null).await.expect("2nd");
    flooder.call("api.version", Value::Null).await.expect("3rd");
    let limited = flooder.call("api.version", Value::Null).await;
    let mut other = f.owner().await;
    let served = other.call("api.version", Value::Null).await;
    time.advance(Duration::from_secs(1));
    let refilled = flooder.call("api.version", Value::Null).await;

    let err = limited.expect_err("limited");
    assert_eq!(err.code(), Some(RpcErrorCode::RateLimited));
    let RpcError::Remote(fault) = err else {
        unreachable!()
    };
    assert_eq!(fault.kind(), Some(ErrorKind::ResourceLimit));
    assert!(served.is_ok(), "another client is not affected");
    assert!(refilled.is_ok(), "the limited connection stays open");
}

#[tokio::test(flavor = "multi_thread")]
async fn an_admin_policy_turning_the_api_off_keeps_the_server_from_starting() {
    let data = tempfile::tempdir().expect("data");
    let runtime = tempfile::tempdir().expect("runtime");
    let policy = AdminPolicy {
        local_api_enabled: Some(false),
        ..AdminPolicy::default()
    };
    let user = UserSettings {
        local_api_enabled: true,
        ..UserSettings::default()
    };
    let (effective, locked) = resolve_settings(&policy, Some(&user), &UserSettings::default());
    let state = LocalApiState::resolve(&effective, &locked);
    let api = Api::open(data.path(), locked, Arc::new(FakeHost::default())).expect("api");
    let auth = Authenticator::new(BearerToken::generate().expect("token"));
    let endpoint = endpoint_in(runtime.path());

    let started = RpcServer::new(Arc::new(api), Arc::new(auth)).start(state, &endpoint);

    assert!(matches!(
        started,
        Err(RpcError::Disabled(LocalApiState::DisabledByPolicy))
    ));
    assert!(matches!(
        RpcClient::open(&endpoint).await,
        Err(RpcError::NotRunning(_))
    ));
}

#[tokio::test(flavor = "multi_thread")]
async fn a_scoped_token_is_held_to_its_scopes_by_the_server() {
    let f = Fixture::start(RpcConfig::default());
    let token = f
        .auth
        .issue_scoped(&[Scope::SessionsRead], Duration::from_secs(60))
        .expect("issue");
    let mut client = RpcClient::open(&f.endpoint).await.expect("open");

    let scopes = client.authenticate(token.expose()).await.expect("auth");
    let read = client.call("sessions.list", Value::Null).await;
    let write = client.call("folders.create", json!({ "name": "x" })).await;
    let send = client
        .call("tabs.send_text", json!({ "tab": 1, "text": "x" }))
        .await;
    let escalate = client
        .call(
            "rpc.issue_token",
            json!({ "scopes": ["sessions:write"], "ttl_secs": 60 }),
        )
        .await;

    assert_eq!(scopes, vec![Scope::SessionsRead]);
    assert!(read.is_ok());
    let err = write.expect_err("write denied");
    assert_eq!(err.code(), Some(RpcErrorCode::PermissionDenied));
    assert!(err.to_string().contains("sessions:write"));
    assert_eq!(code(send), RpcErrorCode::PermissionDenied);
    assert_eq!(code(escalate), RpcErrorCode::PermissionDenied);
    assert_eq!(f.host.sends.load(Ordering::SeqCst), 0);
    assert_eq!(f.folder_count().await, 0);
}

#[tokio::test(flavor = "multi_thread")]
async fn a_profile_is_created_read_and_deleted_over_rpc_with_a_profiles_write_token() {
    let f = Fixture::start(RpcConfig::default());
    let token = f
        .auth
        .issue_scoped(
            &[Scope::SessionsRead, Scope::ProfilesWrite],
            Duration::from_secs(60),
        )
        .expect("issue");
    let mut client = RpcClient::connect(&f.endpoint, token.expose())
        .await
        .expect("connects");
    let keepalive = keepalive_profile("Idle");

    let created = client
        .call(
            "profiles.create",
            json!({ "kind": "keepalive", "profile": keepalive }),
        )
        .await
        .expect("create");
    let read = client
        .call(
            "profiles.get",
            json!({ "kind": "keepalive", "id": created["id"] }),
        )
        .await
        .expect("get");
    let listed = client
        .call("profiles.list", json!({ "kind": "keepalive" }))
        .await
        .expect("list");
    let deleted = client
        .call(
            "profiles.delete",
            json!({ "kind": "keepalive", "id": created["id"] }),
        )
        .await
        .expect("delete");
    let gone = client
        .call(
            "profiles.get",
            json!({ "kind": "keepalive", "id": created["id"] }),
        )
        .await;

    assert_eq!(read, created);
    assert_eq!(
        listed,
        json!([
            { "id": created["id"], "name": "Idle" },
            { "builtin": true, "id": "1a2f48e5-2b4f-52fe-bc66-b30acfdf46ea", "name": "Network Gear" },
        ])
    );
    assert_eq!(deleted, json!({ "reassigned": 0 }));
    assert_eq!(code(gone), RpcErrorCode::NotFound);
}

#[tokio::test(flavor = "multi_thread")]
async fn profile_writes_need_the_profiles_write_scope() {
    let f = Fixture::start(RpcConfig::default());
    let read_only = f
        .auth
        .issue_scoped(
            &[Scope::SessionsRead, Scope::SessionsWrite],
            Duration::from_secs(60),
        )
        .expect("issue");
    let mut client = RpcClient::connect(&f.endpoint, read_only.expose())
        .await
        .expect("connects");

    let create = client
        .call(
            "profiles.create",
            json!({ "kind": "keepalive", "profile": keepalive_profile("x") }),
        )
        .await;
    let default = client
        .call("profiles.set_default", json!({ "kind": "color" }))
        .await;

    let err = create.expect_err("denied");
    assert_eq!(err.code(), Some(RpcErrorCode::PermissionDenied));
    assert!(err.to_string().contains("profiles:write"), "{err}");
    assert_eq!(code(default), RpcErrorCode::PermissionDenied);
    let listed = client
        .call("profiles.list", json!({ "kind": "color" }))
        .await
        .expect("reading profiles needs sessions:read only");
    assert_eq!(listed, json!([]));
    let default = client
        .call("profiles.get_default", json!({ "kind": "button_bar" }))
        .await
        .expect("reading the default needs sessions:read only");
    assert_eq!(default, Value::Null);
}

#[tokio::test(flavor = "multi_thread")]
async fn protocol_profiles_and_effective_sessions_follow_the_read_and_write_scopes() {
    let f = Fixture::start(RpcConfig::default());
    let write_only = f
        .auth
        .issue_scoped(&[Scope::ProfilesWrite], Duration::from_secs(60))
        .expect("issue");
    let reader = f
        .auth
        .issue_scoped(&[Scope::SessionsRead], Duration::from_secs(60))
        .expect("issue");
    let mut writer = RpcClient::connect(&f.endpoint, write_only.expose())
        .await
        .expect("connects");
    let mut reader = RpcClient::connect(&f.endpoint, reader.expose())
        .await
        .expect("connects");
    let session = json!({ "id": uuid::Uuid::new_v4().to_string() });

    let denied = writer.call("sessions.get_effective", session.clone()).await;
    let created = writer
        .call(
            "profiles.create",
            json!({ "kind": "protocol_ssh", "profile": { "kind": "protocol_ssh", "name": "Lab" } }),
        )
        .await
        .expect("profiles:write creates a protocol profile");
    let read = reader
        .call(
            "profiles.get",
            json!({ "kind": "protocol_ssh", "id": created["id"] }),
        )
        .await
        .expect("sessions:read reads it");
    let effective = reader.call("sessions.get_effective", session).await;

    assert_eq!(code(denied), RpcErrorCode::PermissionDenied);
    assert_eq!(read, created);
    assert_eq!(
        code(effective),
        RpcErrorCode::NotFound,
        "past the scope check, an unknown session is not found"
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn the_owner_issues_and_revokes_scoped_tokens_over_rpc() {
    let f = Fixture::start(RpcConfig::default());
    let mut owner = f.owner().await;

    let issued = owner
        .call(
            "rpc.issue_token",
            json!({ "scopes": ["sessions:read"], "ttl_secs": 60 }),
        )
        .await
        .expect("issue");
    let mut scoped = RpcClient::connect(&f.endpoint, issued["token"].as_str().expect("token"))
        .await
        .expect("scoped connects");
    scoped
        .call("sessions.list", Value::Null)
        .await
        .expect("allowed");
    owner
        .call("rpc.revoke_token", json!({ "id": issued["id"] }))
        .await
        .expect("revoke");
    let after = scoped.call("sessions.list", Value::Null).await;

    assert_eq!(issued["expires_in_secs"], 60);
    assert_eq!(code(after), RpcErrorCode::Unauthorized);
    assert_closed(&mut scoped).await;
}

#[tokio::test(flavor = "multi_thread")]
async fn a_second_server_cannot_take_over_a_served_endpoint() {
    let f = Fixture::start(RpcConfig::default());
    let data = tempfile::tempdir().expect("data");
    let api = Api::open(data.path(), LockedFields::default(), f.host.clone()).expect("api");
    let auth = Authenticator::new(BearerToken::generate().expect("token"));

    let second =
        RpcServer::new(Arc::new(api), Arc::new(auth)).start(LocalApiState::Enabled, &f.endpoint);

    assert!(matches!(second, Err(RpcError::AlreadyRunning(_))));
    f.owner()
        .await
        .call("api.version", Value::Null)
        .await
        .expect("the first server still serves");
}

#[tokio::test(flavor = "multi_thread")]
async fn connections_beyond_the_limit_are_turned_away() {
    let f = Fixture::start(RpcConfig {
        max_connections: 1,
        ..RpcConfig::default()
    });
    let mut first = f.owner().await;

    let mut second = RpcClient::open(&f.endpoint).await.expect("open");
    let busy = second.authenticate(&f.owner).await.expect_err("busy");

    assert_eq!(busy.code(), Some(RpcErrorCode::ServerBusy));
    first
        .call("api.version", Value::Null)
        .await
        .expect("the first client is served");
}

#[tokio::test(flavor = "multi_thread")]
async fn a_client_that_disconnects_cancels_its_pending_call() {
    let f = Fixture::start(RpcConfig::default());
    let mut client = f.owner().await;

    let wait = client.call(
        "tabs.wait_for",
        json!({ "tab": 1, "pattern": "$ ", "timeout_ms": 600_000 }),
    );
    let host_waits = async {
        while !f.host.wait_started.load(Ordering::SeqCst) {
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    };
    tokio::select! {
        result = wait => panic!("the wait finished on its own: {result:?}"),
        () = host_waits => {}
    }
    drop(client);

    for _ in 0..600 {
        if f.host.wait_dropped.load(Ordering::SeqCst) {
            return;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    panic!("the host wait was not cancelled after the client left");
}

#[tokio::test(flavor = "multi_thread")]
async fn shutdown_releases_the_endpoint_for_a_new_server() {
    let mut f = Fixture::start(RpcConfig::default());

    f.handle.take().expect("handle").shutdown().await;

    assert!(matches!(
        RpcClient::open(&f.endpoint).await,
        Err(RpcError::NotRunning(_))
    ));
    let restarted = RpcServer::new(f.api.clone(), f.auth.clone())
        .start(LocalApiState::Enabled, &f.endpoint)
        .expect("restart");
    f.owner()
        .await
        .call("api.version", Value::Null)
        .await
        .expect("served again");
    restarted.shutdown().await;
    assert!(f.runtime.path().exists());
}

/// Windows: the anonymous logon is a second identity every thread can impersonate. A pipe with
/// the default DACL lets it open the pipe for reading; ours must refuse it at the OS level,
/// before any token is involved.
#[cfg(windows)]
mod windows_acl {
    #![allow(unsafe_code)]

    use std::io;
    use std::os::windows::ffi::OsStrExt;
    use std::ptr;

    use tokio::net::windows::named_pipe::ServerOptions;
    use windows_sys::Win32::Foundation::{
        CloseHandle, ERROR_ACCESS_DENIED, GENERIC_READ, INVALID_HANDLE_VALUE,
    };
    use windows_sys::Win32::Security::{ImpersonateAnonymousToken, RevertToSelf};
    use windows_sys::Win32::Storage::FileSystem::{CreateFileW, OPEN_EXISTING};
    use windows_sys::Win32::System::Threading::GetCurrentThread;

    use super::*;

    /// Tries to open `path` for reading as the anonymous logon, on a thread of its own.
    fn open_as_anonymous(path: &Path) -> io::Result<()> {
        let wide: Vec<u16> = path.as_os_str().encode_wide().chain([0]).collect();
        std::thread::spawn(move || {
            // SAFETY: impersonation applies to this short-lived thread only and is reverted.
            if unsafe { ImpersonateAnonymousToken(GetCurrentThread()) } == 0 {
                return Err(io::Error::last_os_error());
            }
            // SAFETY: `wide` is NUL-terminated; a valid handle is closed right away.
            let handle = unsafe {
                CreateFileW(
                    wide.as_ptr(),
                    GENERIC_READ,
                    0,
                    ptr::null(),
                    OPEN_EXISTING,
                    0,
                    ptr::null_mut(),
                )
            };
            let result = if handle == INVALID_HANDLE_VALUE {
                Err(io::Error::last_os_error())
            } else {
                // SAFETY: `handle` was just opened.
                unsafe { CloseHandle(handle) };
                Ok(())
            };
            // SAFETY: ends this thread's impersonation.
            unsafe { RevertToSelf() };
            result
        })
        .join()
        .expect("probe thread")
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn another_identity_cannot_open_the_pipe_even_with_no_token_involved() {
        let f = Fixture::start(RpcConfig::default());
        let control = Endpoint::pipe(format!("{}-control", f.endpoint));
        let _default_dacl = ServerOptions::new()
            .create(control.path())
            .expect("control pipe");

        let ours = open_as_anonymous(f.endpoint.path());
        let default = open_as_anonymous(control.path());

        assert!(default.is_ok(), "the probe works: {default:?}");
        let err = ours.expect_err("the owner-only DACL refuses another identity");
        assert_eq!(err.raw_os_error(), Some(ERROR_ACCESS_DENIED as i32));
        f.owner()
            .await
            .call("api.version", Value::Null)
            .await
            .expect("the owner still connects");
    }
}

/// Unix: the directory is 0700 and the socket 0600. As root (CI), a thread switched to an
/// unprivileged uid is a real second user: it must not reach the socket, while the same probe
/// succeeds once the permissions are opened up.
#[cfg(unix)]
mod unix_permissions {
    use std::fs::{self, Permissions};
    use std::os::unix::fs::{MetadataExt, PermissionsExt};

    use super::*;

    #[tokio::test(flavor = "multi_thread")]
    async fn the_socket_and_its_directory_are_private() {
        let f = Fixture::start(RpcConfig::default());
        let dir = f.endpoint.path().parent().expect("dir");

        assert_eq!(fs::metadata(dir).expect("dir").mode() & 0o777, 0o700);
        assert_eq!(
            fs::symlink_metadata(f.endpoint.path())
                .expect("socket")
                .mode()
                & 0o777,
            0o600
        );
    }

    #[cfg(target_os = "linux")]
    fn connect_as_nobody(path: &Path) -> std::io::Result<()> {
        let path = path.to_owned();
        std::thread::spawn(move || {
            rustix::thread::set_thread_uid(rustix::process::Uid::from_raw(65534))?;
            std::os::unix::net::UnixStream::connect(&path).map(drop)
        })
        .join()
        .expect("probe thread")
    }

    #[cfg(target_os = "linux")]
    #[tokio::test(flavor = "multi_thread")]
    async fn another_user_cannot_connect_even_with_no_token_involved() {
        if !rustix::process::geteuid().is_root() {
            eprintln!("skipped: switching to another uid needs root");
            return;
        }
        let f = Fixture::start(RpcConfig::default());
        let dir = f.endpoint.path().parent().expect("dir").to_owned();
        fs::set_permissions(f.runtime.path(), Permissions::from_mode(0o755)).expect("chmod");

        let denied = connect_as_nobody(f.endpoint.path());
        fs::set_permissions(&dir, Permissions::from_mode(0o755)).expect("chmod");
        fs::set_permissions(f.endpoint.path(), Permissions::from_mode(0o666)).expect("chmod");
        let opened = connect_as_nobody(f.endpoint.path());

        let err = denied.expect_err("another user is refused by the file system");
        assert_eq!(err.kind(), std::io::ErrorKind::PermissionDenied);
        assert!(opened.is_ok(), "the probe works: {opened:?}");
    }
}

const RUN: &str = "0123456789abcdef0123456789ABCDEF";
/// What the user "types" into every `ui.secret`.
const TYPED: &str = "c0rrect-h0rse";

#[tokio::test(flavor = "multi_thread")]
async fn a_runs_typed_secrets_go_with_its_token_or_the_owner_connection_that_spoke_for_it() {
    let f = Fixture::start(RpcConfig::default());
    let python = RunKey::parse(RUN).expect("key");
    let mut owner = f.owner().await;
    let issued = owner
        .call(
            "rpc.issue_token",
            json!({ "scopes": ["ui:prompt"], "ttl_secs": 60, "label": "sudo.py", "run": RUN }),
        )
        .await
        .expect("issue");
    let mut scoped = RpcClient::connect(&f.endpoint, issued["token"].as_str().expect("token"))
        .await
        .expect("scoped connects");

    let answer = scoped
        .call("ui.secret", json!({ "label": "sudo password" }))
        .await
        .expect("asked");
    assert!(SecretHandle::parse(answer["handle"].as_str().expect("handle")).is_ok());
    assert!(!answer.to_string().contains(TYPED), "{answer}");
    assert_eq!(f.api.secrets().held(&python), 1);
    owner
        .call("rpc.revoke_token", json!({ "id": issued["id"] }))
        .await
        .expect("revoke");
    assert_eq!(f.api.secrets().held(&python), 0, "gone with the token");

    let forwarded = RunKey::generate();
    let mut cli = f.owner().await;
    cli.call(
        "rpc.set_origin",
        json!({ "label": "sudo.lua", "attended": true, "run": forwarded.as_str() }),
    )
    .await
    .expect("set");
    cli.call("ui.secret", json!({})).await.expect("asked");
    assert_eq!(f.api.secrets().held(&forwarded), 1);
    drop(cli);

    for _ in 0..600 {
        if f.api.secrets().held(&forwarded) == 0 {
            return;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    panic!("the run's secrets outlived the connection that spoke for it");
}

impl Fixture {
    fn prompts(&self) -> Vec<CallOrigin> {
        self.host.prompts.lock().expect("lock").clone()
    }

    async fn issue(&self, claims: Value) -> RpcClient {
        let mut params = json!({ "scopes": ["ui:prompt"], "ttl_secs": 60 });
        params
            .as_object_mut()
            .expect("object")
            .extend(claims.as_object().expect("claims").clone());
        let issued = self
            .owner()
            .await
            .call("rpc.issue_token", params)
            .await
            .expect("issue");
        RpcClient::connect(&self.endpoint, issued["token"].as_str().expect("token"))
            .await
            .expect("scoped connects")
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn a_token_issued_for_an_unattended_run_cannot_open_a_dialog() {
    let f = Fixture::start(RpcConfig::default());
    let mut client = f
        .issue(json!({ "label": "job.py", "attended": false, "run": RUN }))
        .await;

    let without = client.call("ui.confirm", json!({ "title": "Go?" })).await;
    let with = client
        .call("ui.confirm", json!({ "title": "Go?", "default": false }))
        .await;

    let err = without.expect_err("no default");
    assert_eq!(err.code(), Some(RpcErrorCode::Unavailable));
    assert!(err.to_string().contains("unattended"), "{err}");
    assert_eq!(with.expect("default"), json!({ "confirmed": false }));
    assert!(f.prompts().is_empty());
}

#[tokio::test(flavor = "multi_thread")]
async fn a_token_issued_for_an_attended_run_asks_as_its_script_and_run() {
    let f = Fixture::start(RpcConfig::default());
    let mut named = f.issue(json!({ "label": "deploy.py", "run": RUN })).await;
    let mut generated = f.issue(json!({ "label": "deploy.py" })).await;
    let mut again = f.issue(json!({})).await;

    for client in [&mut named, &mut generated, &mut again] {
        let answer = client.call("ui.confirm", json!({})).await.expect("asked");
        assert_eq!(answer, json!({ "confirmed": true }));
    }

    let prompts = f.prompts();
    let key = RunKey::parse(RUN).expect("key");
    assert_eq!(
        prompts[0],
        CallOrigin::new("deploy.py", true)
            .with_run(key)
            .with_tab_access(TabAccess::Unbound)
            .with_local_shells(LocalShellAccess::Refused)
            .with_credential_access(CredentialAccess::Scoped { assign: false })
    );
    let generated = prompts[1].run().expect("a key is generated");
    let anonymous = prompts[2].run().expect("a key is generated");
    assert_eq!(prompts[1].label(), "deploy.py");
    assert!(prompts[1].attended());
    assert_eq!(prompts[2].label(), "");
    assert!(prompts[2].attended());
    assert_ne!(generated, anonymous);
    assert_ne!(Some(generated), prompts[0].run());
}

#[tokio::test(flavor = "multi_thread")]
async fn token_claims_are_validated() {
    let f = Fixture::start(RpcConfig::default());
    let mut owner = f.owner().await;

    for claims in [
        json!({ "run": "abc" }),
        json!({ "run": "z".repeat(32) }),
        json!({ "label": "a".repeat(121) }),
        json!({ "label": "line\nbreak" }),
        json!({ "attended": "no" }),
    ] {
        let mut params = json!({ "scopes": ["ui:prompt"], "ttl_secs": 60 });
        params
            .as_object_mut()
            .expect("object")
            .extend(claims.as_object().expect("claims").clone());
        let result = owner.call("rpc.issue_token", params).await;
        assert_eq!(code(result), RpcErrorCode::InvalidParams, "{claims}");
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn only_the_owner_sets_the_origin_of_its_own_connection() {
    let f = Fixture::start(RpcConfig::default());
    let mut scoped = f.issue(json!({ "label": "job.py" })).await;
    let mut owner = f.owner().await;
    let mut other = f.owner().await;

    let denied = scoped
        .call("rpc.set_origin", json!({ "label": "x", "attended": true }))
        .await;
    let first = owner
        .call("ui.confirm", json!({}))
        .await
        .expect("anonymous");
    owner
        .call(
            "rpc.set_origin",
            json!({ "label": "cron.lua", "attended": false, "run": RUN }),
        )
        .await
        .expect("set");
    let unattended = owner.call("ui.confirm", json!({})).await;
    let untouched = other.call("ui.confirm", json!({})).await.expect("other");
    owner
        .call(
            "rpc.set_origin",
            json!({ "label": "cron.lua", "attended": true }),
        )
        .await
        .expect("set again");
    owner.call("ui.confirm", json!({})).await.expect("attended");
    owner
        .call(
            "rpc.set_origin",
            json!({ "label": "shell.lua", "attended": true, "local_shells": true }),
        )
        .await
        .expect("set with local shells");
    owner.call("ui.confirm", json!({})).await.expect("local");
    let invalid = owner
        .call(
            "rpc.set_origin",
            json!({ "label": "x", "attended": true, "run": "short" }),
        )
        .await;

    assert_eq!(code(denied), RpcErrorCode::PermissionDenied);
    assert_eq!(first, json!({ "confirmed": true }));
    assert_eq!(untouched, json!({ "confirmed": true }));
    assert_eq!(code(unattended), RpcErrorCode::Unavailable);
    assert_eq!(code(invalid), RpcErrorCode::InvalidParams);
    assert_eq!(
        f.prompts(),
        [
            CallOrigin::anonymous(),
            CallOrigin::anonymous(),
            CallOrigin::new("cron.lua", true)
                .with_tab_access(TabAccess::Unbound)
                .with_local_shells(LocalShellAccess::Refused)
                .with_credential_access(CredentialAccess::limited([], false)),
            CallOrigin::new("shell.lua", true)
                .with_tab_access(TabAccess::Unbound)
                .with_credential_access(CredentialAccess::limited([], false))
        ]
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn a_set_origin_without_credentials_may_assign_none() {
    let f = Fixture::start(RpcConfig::default());
    let mut owner = f.owner().await;
    let entry = CredentialRef::random();
    let origin = |extra: Value| {
        let mut params = json!({ "label": "sync.lua", "attended": true });
        params
            .as_object_mut()
            .expect("object")
            .extend(extra.as_object().expect("extra").clone());
        params
    };

    for extra in [
        json!({}),
        json!({ "credentials": [entry] }),
        json!({ "assign_credentials": true }),
    ] {
        owner
            .call("rpc.set_origin", origin(extra))
            .await
            .expect("set");
        owner.call("ui.confirm", json!({})).await.expect("asked");
    }
    let too_many: Vec<_> = (0..=CallOrigin::MAX_CREDENTIALS)
        .map(|_| CredentialRef::random())
        .collect();
    let refused = owner
        .call("rpc.set_origin", origin(json!({ "credentials": too_many })))
        .await;

    assert_eq!(code(refused), RpcErrorCode::InvalidParams);
    let access: Vec<_> = f
        .prompts()
        .iter()
        .map(|origin| origin.credential_access().clone())
        .collect();
    assert_eq!(
        access,
        [
            CredentialAccess::limited([], false),
            CredentialAccess::limited([entry], false),
            CredentialAccess::limited([], true),
        ]
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn a_scoped_token_assigns_only_with_the_scope() {
    let f = Fixture::start(RpcConfig::default());
    let mut without = f.issue(json!({ "scopes": ["ui:prompt"] })).await;
    let mut with = f
        .issue(json!({ "scopes": ["ui:prompt", "credentials:assign"] }))
        .await;

    without.call("ui.confirm", json!({})).await.expect("asked");
    with.call("ui.confirm", json!({})).await.expect("asked");

    let access: Vec<_> = f
        .prompts()
        .iter()
        .map(|origin| origin.credential_access().clone())
        .collect();
    assert_eq!(
        access,
        [
            CredentialAccess::Scoped { assign: false },
            CredentialAccess::Scoped { assign: true },
        ]
    );
}

fn send_to(tab: u64) -> Value {
    json!({ "tab": tab, "text": "x" })
}

#[tokio::test(flavor = "multi_thread")]
async fn a_token_bound_to_a_tab_acts_on_that_tab_only() {
    let f = Fixture::start(RpcConfig::default());
    let write = |extra: Value| {
        let mut claims = json!({ "scopes": ["tabs:write"] });
        claims
            .as_object_mut()
            .expect("object")
            .extend(extra.as_object().expect("extra").clone());
        claims
    };
    let mut a = f.issue(write(json!({ "tab": 1 }))).await;
    let mut b = f.issue(write(json!({ "tab": 2 }))).await;
    let mut any = f
        .issue(json!({ "scopes": ["tabs:write", "tabs:any"], "tab": 1 }))
        .await;
    let mut unbound = f.issue(write(json!({}))).await;

    a.call("tabs.send_text", send_to(1)).await.expect("own tab");
    let cross = a.call("tabs.send_text", send_to(2)).await;
    b.call("tabs.send_text", send_to(2)).await.expect("own tab");
    let back = b.call("tabs.send_text", send_to(1)).await;
    any.call("tabs.send_text", send_to(2))
        .await
        .expect("tabs:any");
    let none = unbound.call("tabs.send_text", send_to(1)).await;
    let current = a
        .call(
            "broadcast.send",
            json!({ "target": { "kind": "current_tab" }, "text": "x" }),
        )
        .await;
    let named = a
        .call(
            "broadcast.send",
            json!({ "target": { "kind": "tabs", "tabs": [1] }, "text": "x" }),
        )
        .await;

    assert_eq!(code(cross), RpcErrorCode::TabOutOfScope);
    assert_eq!(code(back), RpcErrorCode::TabOutOfScope);
    assert_eq!(code(none), RpcErrorCode::TabNotBound);
    assert_eq!(code(current), RpcErrorCode::TabOutOfScope);
    assert_eq!(named.expect("its own tab by name"), json!({ "tabs": [] }));
    assert_eq!(*f.host.sent_to.lock().expect("lock"), [1, 2, 2]);
}

#[tokio::test(flavor = "multi_thread")]
async fn reading_a_tabs_text_needs_tabs_read_and_the_tab_the_token_is_bound_to() {
    let f = Fixture::start(RpcConfig::default());
    let mut reader = f.issue(json!({ "scopes": ["tabs:read"], "tab": 1 })).await;
    let mut writer = f.issue(json!({ "scopes": ["tabs:write"], "tab": 1 })).await;

    let page = reader
        .call("tabs.read_text", json!({ "tab": 1, "from_line": 0 }))
        .await
        .expect("its own tab");
    let other = reader.call("tabs.read_text", json!({ "tab": 2 })).await;
    let invalid = reader
        .call("tabs.read_text", json!({ "tab": 1, "max_lines": 0 }))
        .await;
    let denied = writer.call("tabs.read_text", json!({ "tab": 1 })).await;

    assert_eq!(
        page,
        json!({ "lines": ["$ "], "first_line": 0, "next_line": 1, "oldest_line": 0,
                "lost_lines": 0, "truncated": false })
    );
    assert_eq!(code(other), RpcErrorCode::TabOutOfScope);
    assert_eq!(code(invalid), RpcErrorCode::InvalidParams);
    assert_eq!(code(denied), RpcErrorCode::PermissionDenied);
}

#[tokio::test(flavor = "multi_thread")]
async fn an_owner_connection_reaches_every_tab_until_its_origin_binds_it() {
    let f = Fixture::start(RpcConfig::default());
    let mut owner = f.owner().await;
    let origin = |extra: Value| {
        let mut params = json!({ "label": "cron.lua", "attended": false });
        params
            .as_object_mut()
            .expect("object")
            .extend(extra.as_object().expect("extra").clone());
        params
    };

    owner
        .call("tabs.send_text", send_to(5))
        .await
        .expect("never set an origin");
    owner
        .call("rpc.set_origin", origin(json!({ "tab": 3 })))
        .await
        .expect("bound");
    let other = owner.call("tabs.send_text", send_to(5)).await;
    owner
        .call("tabs.send_text", send_to(3))
        .await
        .expect("its tab");
    owner
        .call("rpc.set_origin", origin(json!({})))
        .await
        .expect("unbound");
    let none = owner.call("tabs.send_text", send_to(3)).await;
    let listed = owner.call("sessions.list", Value::Null).await;
    owner
        .call("rpc.set_origin", origin(json!({ "any_tab": true })))
        .await
        .expect("any tab");
    owner
        .call("tabs.send_text", send_to(5))
        .await
        .expect("any tab");
    let both = owner
        .call(
            "rpc.set_origin",
            origin(json!({ "tab": 3, "any_tab": true })),
        )
        .await;

    assert_eq!(code(other), RpcErrorCode::TabOutOfScope);
    assert_eq!(code(none), RpcErrorCode::TabNotBound);
    assert_eq!(listed.expect("metadata"), json!([]));
    assert_eq!(code(both), RpcErrorCode::InvalidParams);
    assert_eq!(*f.host.sent_to.lock().expect("lock"), [5, 3, 5]);
}

#[tokio::test(flavor = "multi_thread")]
async fn a_revoked_token_makes_no_call_at_all() {
    let f = Fixture::start(RpcConfig::default());
    let issued = f
        .owner()
        .await
        .call(
            "rpc.issue_token",
            json!({ "scopes": ["ui:prompt"], "ttl_secs": 60, "attended": false }),
        )
        .await
        .expect("issue");
    let mut scoped = RpcClient::connect(&f.endpoint, issued["token"].as_str().expect("token"))
        .await
        .expect("connects");
    f.owner()
        .await
        .call("rpc.revoke_token", json!({ "id": issued["id"] }))
        .await
        .expect("revoke");

    let result = scoped.call("ui.confirm", json!({ "default": true })).await;

    assert_eq!(code(result), RpcErrorCode::Unauthorized);
    assert!(f.prompts().is_empty());
}

#[tokio::test(flavor = "multi_thread")]
async fn run_info_reports_the_binding_a_token_or_an_owner_origin_carries() {
    let f = Fixture::start(RpcConfig::default());
    let mut scoped = f
        .issue(json!({ "scopes": ["tabs:read"], "tab": 1, "label": "job.py", "attended": false }))
        .await;
    let mut any = f
        .issue(json!({ "scopes": ["tabs:read", "tabs:any"], "label": "fleet.py" }))
        .await;
    let mut owner = f.owner().await;

    let bound = scoped.call("run.info", Value::Null).await.expect("bound");
    let widened = any.call("run.info", Value::Null).await.expect("any tab");
    let fresh = owner.call("run.info", Value::Null).await.expect("owner");
    owner
        .call(
            "rpc.set_origin",
            json!({ "label": "cron.lua", "attended": false, "tab": 3 }),
        )
        .await
        .expect("origin");
    let set = owner.call("run.info", Value::Null).await.expect("set");

    assert_eq!(
        bound,
        json!({ "tab": 1, "any_tab": false, "attended": false, "label": "job.py" })
    );
    assert_eq!(
        widened,
        json!({ "tab": null, "any_tab": true, "attended": true, "label": "fleet.py" })
    );
    assert_eq!(fresh["any_tab"], json!(true));
    assert_eq!(fresh["tab"], Value::Null);
    assert_eq!(
        set,
        json!({ "tab": 3, "any_tab": false, "attended": false, "label": "cron.lua" })
    );
}

impl Fixture {
    fn run_updates(&self) -> Vec<(RunKey, RunUpdate)> {
        self.host.run_updates.lock().expect("lock").clone()
    }

    /// A client connected with a new scoped token (by default one that holds only `vault:list`, which
    /// the reports do not need), and the token's text.
    async fn issue_with_token(&self, claims: Value) -> (String, RpcClient) {
        let mut params = json!({ "scopes": ["vault:list"], "ttl_secs": 60 });
        params
            .as_object_mut()
            .expect("object")
            .extend(claims.as_object().expect("claims").clone());
        let issued = self
            .owner()
            .await
            .call("rpc.issue_token", params)
            .await
            .expect("issue");
        let token = issued["token"].as_str().expect("token").to_owned();
        let client = RpcClient::connect(&self.endpoint, &token)
            .await
            .expect("scoped connects");
        (token, client)
    }
}

/// A `run.set_result` and a `run.set_progress` that carry `token` in every text.
fn reports_carrying(token: &str) -> (Value, Value) {
    let result = json!({
        "status": "info",
        "summary": format!("key {token}"),
        "rows": [{ "label": format!("{token} label"), "value": format!("a{token}b{token}") }],
        "sections": [{
            "title": format!("t {token}"),
            "text": format!("x {token}\ny {token}"),
            "rows": [{ "label": token, "value": format!("v{token}") }],
        }],
    });
    let progress = json!({ "fraction": 0.25, "message": format!("m {token}") });
    (result, progress)
}

#[tokio::test(flavor = "multi_thread")]
async fn a_token_without_a_scope_for_it_reports_progress_and_a_result_as_its_run() {
    let f = Fixture::start(RpcConfig::default());
    let (_, mut client) = f
        .issue_with_token(json!({ "label": "job.py", "run": RUN }))
        .await;

    let progress = client
        .call(
            "run.set_progress",
            json!({ "fraction": 0.5, "message": "half" }),
        )
        .await
        .expect("progress");
    let result = client
        .call("run.set_result", json!({ "summary": "done" }))
        .await
        .expect("result");

    assert_eq!((progress, result), (Value::Null, Value::Null));
    let key = RunKey::parse(RUN).expect("key");
    let updates = f.run_updates();
    assert_eq!(updates.len(), 2, "{updates:?}");
    assert!(updates.iter().all(|(run, _)| *run == key), "{updates:?}");
    assert!(matches!(updates[0].1, RunUpdate::Progress(_)));
    assert!(matches!(updates[1].1, RunUpdate::Result(_)));
}

#[tokio::test(flavor = "multi_thread")]
async fn a_connection_that_is_no_run_is_accepted_and_the_host_sees_nothing() {
    let f = Fixture::start(RpcConfig::default());
    let mut owner = f.owner().await;

    let progress = owner
        .call("run.set_progress", json!({ "fraction": 0.5 }))
        .await
        .expect("progress");

    assert_eq!(progress, Value::Null);
    assert!(f.run_updates().is_empty());
}

#[tokio::test(flavor = "multi_thread")]
async fn a_scoped_connection_never_passes_its_own_token_to_the_host_in_a_report() {
    let f = Fixture::start(RpcConfig::default());
    let (token, mut client) = f
        .issue_with_token(json!({ "label": "job.py", "run": RUN }))
        .await;
    let (result, progress) = reports_carrying(&token);

    client.call("run.set_result", result).await.expect("result");
    client
        .call("run.set_progress", progress)
        .await
        .expect("progress");

    assert_token_masked(&f, &token);
}

#[tokio::test(flavor = "multi_thread")]
async fn an_owner_connection_never_passes_its_own_token_to_the_host_in_a_report() {
    let f = Fixture::start(RpcConfig::default());
    let mut owner = f.owner().await;
    owner
        .call(
            "rpc.set_origin",
            json!({ "label": "cli", "attended": true, "run": RUN }),
        )
        .await
        .expect("origin");
    let (result, progress) = reports_carrying(&f.owner);

    owner.call("run.set_result", result).await.expect("result");
    owner
        .call("run.set_progress", progress)
        .await
        .expect("progress");

    assert_token_masked(&f, &f.owner);
}

/// The host got both reports with `<secret>` where the token was, and the token nowhere.
fn assert_token_masked(f: &Fixture, token: &str) {
    let updates = f.run_updates();
    let shown = format!("{updates:?}");
    assert_eq!(updates.len(), 2, "{shown}");
    assert!(!shown.contains(token), "{shown}");
    let RunUpdate::Result(result) = &updates[0].1 else {
        panic!("a result first: {shown}");
    };
    assert_eq!(result.summary.as_deref(), Some("key <secret>"));
    assert_eq!(result.rows[0].label, "<secret> label");
    assert_eq!(result.rows[0].value, "a<secret>b<secret>");
    assert_eq!(result.sections[0].title, "t <secret>");
    assert_eq!(
        result.sections[0].text.as_deref(),
        Some("x <secret>\ny <secret>")
    );
    assert_eq!(result.sections[0].rows[0].label, "<secret>");
    assert_eq!(result.sections[0].rows[0].value, "v<secret>");
    let RunUpdate::Progress(progress) = &updates[1].1 else {
        panic!("progress second: {shown}");
    };
    assert_eq!(progress.message.as_deref(), Some("m <secret>"));
}

#[tokio::test(flavor = "multi_thread")]
async fn only_the_connections_own_token_is_masked_and_only_in_run_calls() {
    let f = Fixture::start(RpcConfig::default());
    let (token, mut client) = f
        .issue_with_token(json!({
            "scopes": ["tabs:write", "tabs:any"],
            "label": "job.py",
            "run": RUN,
        }))
        .await;

    client
        .call(
            "run.set_result",
            json!({ "summary": format!("owner {} own {token}", f.owner) }),
        )
        .await
        .expect("result");
    client
        .call(
            "tabs.send_text",
            json!({ "tab": 1, "text": format!("echo {token}") }),
        )
        .await
        .expect("send");

    let updates = f.run_updates();
    let RunUpdate::Result(result) = &updates[0].1 else {
        panic!("a result: {updates:?}");
    };
    assert_eq!(
        result.summary.as_deref(),
        Some(format!("owner {} own <secret>", f.owner).as_str()),
        "another connection's token is not this one's to mask"
    );
    let sent = f.host.sent_bytes.lock().expect("lock").clone();
    assert_eq!(sent, [format!("echo {token}").into_bytes()]);
}

#[tokio::test(flavor = "multi_thread")]
async fn the_limits_apply_to_the_text_after_the_token_is_masked() {
    let f = Fixture::start(RpcConfig::default());
    let (token, mut client) = f
        .issue_with_token(json!({ "label": "job.py", "run": RUN }))
        .await;
    // Longer than the 1000 characters a value may hold until the token is masked.
    let value = token.repeat(1000 / token.len() + 2);
    assert!(value.chars().count() > 1000);

    client
        .call(
            "run.set_result",
            json!({ "rows": [{ "label": "k", "value": value }] }),
        )
        .await
        .expect("fits once masked");
    let too_long = client
        .call(
            "run.set_result",
            json!({ "rows": [{ "label": "k", "value": "x".repeat(1001) }] }),
        )
        .await;

    assert_eq!(code(too_long), RpcErrorCode::InvalidParams);
    assert_eq!(f.run_updates().len(), 1);
}

impl Fixture {
    fn secret_reads(&self) -> Vec<(String, String)> {
        self.host.secret_reads.lock().expect("lock").clone()
    }
}

const SCRIPT_CLAIMS: &str = "network/netbox_sync.py";

fn read_netbox() -> Value {
    json!({ "name": "netbox" })
}

/// The message of the server's refusal, which must be `PermissionDenied`.
fn denied(result: Result<Value, RpcError>) -> String {
    let err = result.expect_err("refused");
    assert_eq!(err.code(), Some(RpcErrorCode::PermissionDenied), "{err}");
    err.to_string()
}

#[tokio::test(flavor = "multi_thread")]
async fn a_token_reads_a_script_secret_only_with_the_scope_its_script_and_the_listed_name() {
    let f = Fixture::start(RpcConfig::default());
    f.auth.allow_owner_script_claims(true);
    let claims = json!({ "script": SCRIPT_CLAIMS, "secrets": ["netbox"], "run": RUN });
    let issue = |scopes: Value, claims: Value| {
        let mut params = claims;
        params["scopes"] = scopes;
        f.issue_with_token(params)
    };
    let (_, mut no_scope) = issue(json!(["ui:prompt"]), claims.clone()).await;
    let (_, mut write_only) = issue(json!(["secrets:write"]), claims.clone()).await;
    let (_, mut no_script) = issue(json!(["secrets:read"]), json!({ "secrets": ["netbox"] })).await;
    let (_, mut unlisted) =
        issue(json!(["secrets:read"]), json!({ "script": SCRIPT_CLAIMS })).await;
    let (_, mut reader) = issue(json!(["secrets:read"]), claims).await;

    let no_scope = denied(no_scope.call("secrets.get", read_netbox()).await);
    let write_only = denied(write_only.call("secrets.get", read_netbox()).await);
    let no_script = denied(no_script.call("secrets.get", read_netbox()).await);
    let unlisted = denied(unlisted.call("secrets.get", read_netbox()).await);
    assert!(f.secret_reads().is_empty(), "nothing reached the host yet");
    let read = reader.call("secrets.get", read_netbox()).await;
    let missing = reader
        .call("secrets.get", json!({ "name": "nautobot" }))
        .await;

    assert!(no_scope.contains("`secrets:read`"), "{no_scope}");
    assert!(!no_scope.contains("netbox"), "{no_scope}");
    assert!(write_only.contains("`secrets:read`"), "{write_only}");
    assert!(no_script.contains("only a script run"), "{no_script}");
    assert!(unlisted.contains("not listed"), "{unlisted}");
    assert_eq!(read.expect("read"), json!({ "value": SCRIPT_SECRET }));
    assert!(
        denied(missing).contains("not listed"),
        "a name the claims do not list never reaches the host"
    );
    assert_eq!(
        f.secret_reads(),
        [(SCRIPT_CLAIMS.to_owned(), "netbox".to_owned())]
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn an_owner_connection_reads_a_script_secret_only_once_its_origin_names_the_script() {
    let f = Fixture::start(RpcConfig::default());
    f.auth.allow_owner_script_claims(true);
    let mut owner = f.owner().await;

    let anonymous = denied(owner.call("secrets.get", read_netbox()).await);
    owner
        .call(
            "rpc.set_origin",
            json!({ "label": "sync.lua", "attended": false, "run": RUN,
                    "script": SCRIPT_CLAIMS, "secrets": ["netbox"] }),
        )
        .await
        .expect("origin");
    let read = owner.call("secrets.get", read_netbox()).await;

    assert!(anonymous.contains("only a script run"), "{anonymous}");
    assert_eq!(read.expect("read"), json!({ "value": SCRIPT_SECRET }));
}

#[tokio::test(flavor = "multi_thread")]
async fn the_owner_token_names_a_script_only_once_the_user_allows_it() {
    let f = Fixture::start(RpcConfig::default());
    let mut owner = f.owner().await;
    let as_script = json!({ "label": "sync.lua", "attended": false, "run": RUN,
                            "script": SCRIPT_CLAIMS, "secrets": ["netbox"] });
    let token_as_script = json!({ "scopes": ["secrets:read"], "ttl_secs": 60,
                                  "script": SCRIPT_CLAIMS, "secrets": ["netbox"] });

    let origin = denied(owner.call("rpc.set_origin", as_script.clone()).await);
    let token = denied(owner.call("rpc.issue_token", token_as_script.clone()).await);
    let plain = owner
        .call(
            "rpc.set_origin",
            json!({ "label": "job.lua", "attended": false, "run": RUN, "secrets": ["netbox"] }),
        )
        .await;
    let read = denied(owner.call("secrets.get", read_netbox()).await);

    assert!(origin.contains("act as a script"), "{origin}");
    assert!(
        origin.contains("Forwarded script secrets"),
        "names the setting: {origin}"
    );
    assert!(token.contains("act as a script"), "{token}");
    plain.expect("an origin without a script identity is the standard flow");
    assert!(read.contains("only a script run"), "{read}");

    f.auth.allow_owner_script_claims(true);
    owner
        .call("rpc.set_origin", as_script)
        .await
        .expect("allowed origin");
    owner
        .call("rpc.issue_token", token_as_script)
        .await
        .expect("allowed token");
    let read = owner.call("secrets.get", read_netbox()).await;
    assert_eq!(read.expect("read"), json!({ "value": SCRIPT_SECRET }));
}

#[tokio::test(flavor = "multi_thread")]
async fn script_identities_and_secret_names_in_claims_are_validated() {
    let f = Fixture::start(RpcConfig::default());
    let mut owner = f.owner().await;
    let bad = [
        json!({ "script": "../outside.py" }),
        json!({ "script": "file:relative.py" }),
        json!({ "script": "a\nb.py" }),
        json!({ "script": "" }),
        json!({ "secrets": ["NetBox"] }),
        json!({ "secrets": "netbox" }),
        json!({ "secrets": (0..=256).map(|n| format!("s{n}")).collect::<Vec<_>>() }),
    ];

    for claims in bad {
        let mut token = json!({ "scopes": ["secrets:read"], "ttl_secs": 60 });
        let mut origin = json!({ "label": "x", "attended": true });
        for params in [&mut token, &mut origin] {
            params
                .as_object_mut()
                .expect("object")
                .extend(claims.as_object().expect("claims").clone());
        }
        let issued = owner.call("rpc.issue_token", token).await;
        let set = owner.call("rpc.set_origin", origin).await;
        assert_eq!(code(issued), RpcErrorCode::InvalidParams, "{claims}");
        assert_eq!(code(set), RpcErrorCode::InvalidParams, "{claims}");
    }
    assert!(denied(owner.call("secrets.get", read_netbox()).await).contains("only a script run"));
}

#[tokio::test(flavor = "multi_thread")]
async fn a_script_secret_a_token_read_is_masked_in_its_runs_reports() {
    let f = Fixture::start(RpcConfig::default());
    f.auth.allow_owner_script_claims(true);
    let (_, mut client) = f
        .issue_with_token(json!({
            "scopes": ["secrets:read"], "script": SCRIPT_CLAIMS, "secrets": ["netbox"],
            "run": RUN,
        }))
        .await;

    client
        .call("secrets.get", read_netbox())
        .await
        .expect("read");
    client
        .call(
            "run.set_result",
            json!({ "summary": format!("token {SCRIPT_SECRET}") }),
        )
        .await
        .expect("result");

    let shown = format!("{:?}", f.run_updates());
    assert!(shown.contains("token <secret>"), "{shown}");
    assert!(!shown.contains(SCRIPT_SECRET), "{shown}");
}

/// A server over an empty store that hands owner rights as `handoff` says.
fn serve_handing_off(data: &Path, runtime: &Path, handoff: OwnerHandoff) -> (RpcHandle, Endpoint) {
    let api = Api::open(data, LockedFields::default(), Arc::new(FakeHost::default())).expect("api");
    let auth = Authenticator::new(BearerToken::generate().expect("token"));
    let endpoint = endpoint_in(runtime);
    let handle = RpcServer::new(Arc::new(api), Arc::new(auth))
        .with_owner_handoff(handoff)
        .start(LocalApiState::Enabled, &endpoint)
        .expect("start");
    (handle, endpoint)
}

#[tokio::test(flavor = "multi_thread")]
async fn the_handoff_makes_an_owner_of_the_named_process_only() {
    let me = std::process::id();
    let refusing = [
        OwnerHandoff::Nobody,
        OwnerHandoff::Process(me + 1),
        OwnerHandoff::Executable(Path::new("no-such-folder").join("transitus-cli")),
    ];

    for handoff in refusing {
        let (data, runtime) = (TempDir::new().expect("data"), TempDir::new().expect("rt"));
        let (handle, endpoint) = serve_handing_off(data.path(), runtime.path(), handoff.clone());
        let mut client = RpcClient::open(&endpoint).await.expect("open");

        let refused = client.take_owner().await.expect_err("refused");
        let after = client.call("folders.list", Value::Null).await;

        assert_eq!(
            refused.code(),
            Some(RpcErrorCode::Unauthorized),
            "{handoff:?}"
        );
        assert!(refused.to_string().contains("transitus-cli"), "{refused}");
        assert!(after.is_err(), "the connection is closed: {handoff:?}");
        handle.shutdown().await;
    }

    let (data, runtime) = (TempDir::new().expect("data"), TempDir::new().expect("rt"));
    let (handle, endpoint) =
        serve_handing_off(data.path(), runtime.path(), OwnerHandoff::Process(me));
    let mut owner = RpcClient::open(&endpoint).await.expect("open");
    owner.take_owner().await.expect("owner rights");
    let listed = owner.call("folders.list", Value::Null).await;
    let issued = owner
        .call(
            "rpc.issue_token",
            json!({ "scopes": ["sessions:read"], "ttl_secs": 60 }),
        )
        .await;
    let again = owner.take_owner().await;

    assert_eq!(listed.expect("owner call"), json!([]));
    issued.expect("only an owner issues tokens");
    assert!(again.is_err(), "already authenticated");
    handle.shutdown().await;
}
