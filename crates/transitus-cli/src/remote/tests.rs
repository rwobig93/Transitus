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
        use transitus_script::rpc::{
            Authenticator, BearerToken, LocalApiState, OwnerHandoff, RpcServer,
        };

        let dir = tempfile::tempdir().expect("tempdir");
        let api = Api::open(
            dir.path(),
            transitus_core::settings::LockedFields::default(),
            Arc::new(crate::HeadlessHost::default()),
        )
        .expect("api");
        #[cfg(windows)]
        let endpoint = Endpoint::pipe(format!(
            r"\\.\pipe\transitus-cli-unit-{}",
            uuid::Uuid::new_v4().simple()
        ));
        #[cfg(unix)]
        let endpoint = Endpoint::in_runtime_dir(Some(dir.path().as_os_str())).expect("endpoint");
        let runtime = crate::runtime().expect("runtime");
        let auth = Arc::new(Authenticator::new(BearerToken::generate().expect("owner")));
        let server = {
            let _entered = runtime.enter();
            RpcServer::new(Arc::new(api), auth.clone())
                .with_owner_handoff(OwnerHandoff::Process(std::process::id()))
                .start(LocalApiState::Enabled, &endpoint)
                .expect("server")
        };
        let gui = GuiConnection::detect(&endpoint, &runtime)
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
    let params = Link::origin_params(&CallOrigin::new(long, false), ApiVersion::CURRENT);

    let label = params["label"].as_str().expect("label");
    assert!(RunClaims::label_is_valid(label), "{label:?}");
    assert_eq!(params["attended"], json!(false));
    assert!(params.get("run").is_none());
}

fn assigning(entries: &[CredentialRef], assign: bool) -> CallOrigin {
    CallOrigin::new("sync.lua", false)
        .with_credential_access(CredentialAccess::limited(entries.iter().copied(), assign))
}

#[test]
fn origin_params_omit_credential_access_when_there_is_none() {
    let entry = CredentialRef::random();
    let none = Link::origin_params(&assigning(&[], false), ApiVersion::CURRENT);
    let some = Link::origin_params(&assigning(&[entry], true), ApiVersion::CURRENT);

    assert!(none.get("credentials").is_none(), "{none}");
    assert!(none.get("assign_credentials").is_none(), "{none}");
    assert_eq!(some["credentials"], json!([entry]));
    assert_eq!(some["assign_credentials"], json!(true));
}

#[test]
fn origin_params_omit_credential_access_for_a_window_older_than_1_8() {
    let origin = assigning(&[CredentialRef::random()], true);
    let older = Link::origin_params(&origin, ApiVersion { major: 1, minor: 7 });

    assert!(older.get("credentials").is_none(), "{older}");
    assert!(older.get("assign_credentials").is_none(), "{older}");
}

#[test]
fn no_more_assignable_entries_are_sent_than_the_window_takes() {
    let entries: Vec<_> = (0..CallOrigin::MAX_CREDENTIALS + 1)
        .map(|_| CredentialRef::random())
        .collect();
    let params = Link::origin_params(&assigning(&entries, false), ApiVersion::CURRENT);

    assert_eq!(
        params["credentials"].as_array().map(Vec::len),
        Some(CallOrigin::MAX_CREDENTIALS)
    );
}

impl Served {
    /// `tabs.send_text` on `tab` as `origin` through the backend.
    fn send(&self, tab: u64, origin: &CallOrigin) -> Result<Value, ApiError> {
        let request =
            Request::from_json("tabs.send_text", json!({ "tab": tab, "text": "x" })).expect("send");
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
        Link::origin_params(
            &CallOrigin::new("job.lua", false).with_tab_access(access),
            ApiVersion::CURRENT,
        )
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

    let plain = Link::origin_params(&origin, ApiVersion::CURRENT);
    let identified = Link::origin_params(
        &origin.clone().with_script(Some(script.clone())),
        ApiVersion::CURRENT,
    );
    let scripted = Link::origin_params(
        &origin.with_script(Some(script)).with_script_secrets([name]),
        ApiVersion::CURRENT,
    );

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
        .block_on(RemoteApi::new(served.gui.clone()).call_as(request, origin, &CancelToken::new()))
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
    let refused = Link::origin_params(
        &origin.clone().with_local_shells(LocalShellAccess::Refused),
        ApiVersion::CURRENT,
    );
    let allowed = Link::origin_params(&origin, ApiVersion::CURRENT);

    assert_eq!(refused.get("local_shells"), None);
    assert_eq!(allowed["local_shells"], json!(true));
}
