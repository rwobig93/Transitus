//! `secrets.get` and `secrets.set` past their scope: the policy, the caller's identity and its
//! manifest list are checked in that order before the host is asked, and the host's vault
//! refusals are worded for the user. The scope itself is checked before [`Api::call_as`]
//! (`Capabilities::check_request`, the RPC server) and tested there.

use transitus_core::logging::Secret;

use super::*;

const NETBOX: &str = "netbox";
const TOKEN: &str = "nbt_fixture.0123456789abcdef";
const SYNC: &str = "network/netbox_sync.py";

/// The vault side of the fake host: script secrets with their allowed scripts, enforced the way
/// the real vault does (a write never changes the list; a new secret allows only its writer).
#[derive(Default)]
pub(super) struct FakeVault {
    locked: bool,
    secrets: Mutex<HashMap<String, (String, Vec<ScriptIdentity>)>>,
    /// Every call that reached the vault.
    calls: AtomicUsize,
    /// Every refusal of a name the manifest does not list that the host heard of.
    unlisted: Mutex<Vec<(String, String, ScriptSecretAccess)>>,
}

impl FakeVault {
    pub(super) fn unlisted(
        &self,
        script: &ScriptIdentity,
        name: &ScriptSecretName,
        access: ScriptSecretAccess,
    ) {
        self.unlisted
            .lock()
            .expect("lock")
            .push((script.to_string(), name.to_string(), access));
    }

    pub(super) fn get(
        &self,
        script: &ScriptIdentity,
        name: &ScriptSecretName,
    ) -> Result<Secret<String>, ApiError> {
        self.calls.fetch_add(1, Ordering::SeqCst);
        if self.locked {
            return Err(ApiError::new(ErrorKind::Unavailable, "the vault is locked"));
        }
        let secrets = self.secrets.lock().expect("lock");
        let (value, allowed) = secrets
            .get(name.as_str())
            .ok_or_else(|| ApiError::not_found("not found"))?;
        if !allowed.contains(script) {
            return Err(ApiError::denied("not allowed"));
        }
        Ok(Secret::new(value.clone()))
    }

    pub(super) fn set(
        &self,
        script: &ScriptIdentity,
        name: &ScriptSecretName,
        value: Secret<String>,
    ) -> Result<bool, ApiError> {
        self.calls.fetch_add(1, Ordering::SeqCst);
        if self.locked {
            return Err(ApiError::new(ErrorKind::Unavailable, "the vault is locked"));
        }
        let mut secrets = self.secrets.lock().expect("lock");
        match secrets.get_mut(name.as_str()) {
            Some((_, allowed)) if !allowed.contains(script) => Err(ApiError::denied("no")),
            Some((stored, _)) => {
                stored.clone_from(value.expose_secret());
                Ok(false)
            }
            None => {
                let entry = (value.expose_secret().clone(), vec![script.clone()]);
                secrets.insert(name.as_str().to_owned(), entry);
                Ok(true)
            }
        }
    }
}

fn identity(text: &str) -> ScriptIdentity {
    ScriptIdentity::parse(text).expect("identity")
}

fn name(text: &str) -> ScriptSecretName {
    ScriptSecretName::parse(text).expect("name")
}

/// A fixture whose vault holds `netbox` allowing only [`SYNC`].
fn vault_fixture(locked: bool) -> Fixture {
    let vault = FakeVault {
        locked,
        ..FakeVault::default()
    };
    vault
        .secrets
        .lock()
        .expect("lock")
        .insert(NETBOX.to_owned(), (TOKEN.to_owned(), vec![identity(SYNC)]));
    fixture_with(
        LockedFields::default(),
        FakeHost {
            script_vault: vault,
            ..FakeHost::default()
        },
    )
}

/// A run of `script` whose manifest lists `secrets`.
fn script_run(script: &str, secrets: &[&str]) -> CallOrigin {
    CallOrigin::new("netbox_sync.py", false)
        .with_run(RunKey::generate())
        .with_script(Some(identity(script)))
        .with_script_secrets(secrets.iter().map(|secret| name(secret)))
}

impl Fixture {
    async fn as_caller(
        &self,
        origin: &CallOrigin,
        method: &str,
        params: Value,
    ) -> Result<Value, ApiError> {
        let request = Request::from_json(method, params)?;
        self.api.call_as(request, origin, &CancelToken::new()).await
    }

    async fn get_secret(&self, origin: &CallOrigin, secret: &str) -> Result<Value, ApiError> {
        self.as_caller(origin, "secrets.get", json!({ "name": secret }))
            .await
    }

    fn vault_calls(&self) -> usize {
        self.host.script_vault.calls.load(Ordering::SeqCst)
    }

    fn stored(&self, secret: &str) -> Option<(String, Vec<ScriptIdentity>)> {
        self.host
            .script_vault
            .secrets
            .lock()
            .expect("lock")
            .get(secret)
            .cloned()
    }
}

fn assert_refused(result: Result<Value, ApiError>, kind: ErrorKind, message: &str) {
    let err = result.expect_err("refused");
    assert_eq!((err.kind, err.message.as_str()), (kind, message));
}

#[tokio::test]
async fn a_listed_and_allowed_script_reads_the_value() {
    let f = vault_fixture(false);

    let read = f.get_secret(&script_run(SYNC, &[NETBOX]), NETBOX).await;

    assert_eq!(read.expect("read"), json!({ "value": TOKEN }));
}

#[tokio::test]
async fn the_admin_policy_switches_on_and_off_for_an_api_already_shared() {
    let f = vault_fixture(false);
    let run = script_run(SYNC, &[NETBOX]);

    f.api.set_script_secrets_forbidden(true);
    let refused = f.get_secret(&run, NETBOX).await;
    f.api.set_script_secrets_forbidden(false);
    let read = f.get_secret(&run, NETBOX).await;

    assert_refused(
        refused,
        ErrorKind::PermissionDenied,
        "your administrator does not allow scripts to use script secrets",
    );
    assert_eq!(read.expect("read"), json!({ "value": TOKEN }));
}

#[tokio::test]
async fn an_admin_policy_refuses_before_anything_else_is_checked() {
    let mut f = vault_fixture(false);
    f.api = Api::open(f.dir.path(), LockedFields::default(), f.host.clone())
        .expect("open")
        .with_script_secrets_forbidden(true);
    let nameless = CallOrigin::new("x.lua", true).with_run(RunKey::generate());

    for origin in [script_run(SYNC, &[NETBOX]), nameless] {
        assert_refused(
            f.get_secret(&origin, NETBOX).await,
            ErrorKind::PermissionDenied,
            "your administrator does not allow scripts to use script secrets",
        );
    }
    assert_refused(
        f.as_caller(
            &script_run(SYNC, &[NETBOX]),
            "secrets.set",
            json!({ "name": NETBOX, "value": "new" }),
        )
        .await,
        ErrorKind::PermissionDenied,
        "your administrator does not allow scripts to use script secrets",
    );
    assert_eq!(f.vault_calls(), 0);
    assert!(
        f.host
            .script_vault
            .unlisted
            .lock()
            .expect("lock")
            .is_empty()
    );
}

#[tokio::test]
async fn a_caller_without_a_script_identity_or_run_is_refused_before_its_manifest_list() {
    let f = vault_fixture(false);
    let listed = [name(NETBOX)];
    let no_identity = CallOrigin::new("netbox_sync.py", false)
        .with_run(RunKey::generate())
        .with_script_secrets(listed.clone());
    let no_run = CallOrigin::new("netbox_sync.py", false)
        .with_script(Some(identity(SYNC)))
        .with_script_secrets(listed);

    for origin in [no_identity, no_run, CallOrigin::anonymous()] {
        assert_refused(
            f.get_secret(&origin, NETBOX).await,
            ErrorKind::PermissionDenied,
            "only a script run can read script secrets",
        );
        assert_refused(
            f.as_caller(
                &origin,
                "secrets.set",
                json!({ "name": NETBOX, "value": "x" }),
            )
            .await,
            ErrorKind::PermissionDenied,
            "only a script run can write script secrets",
        );
    }
    assert_eq!(f.vault_calls(), 0);
    assert!(
        f.host
            .script_vault
            .unlisted
            .lock()
            .expect("lock")
            .is_empty()
    );
}

#[tokio::test]
async fn a_name_the_manifest_does_not_list_is_refused_without_asking_the_vault() {
    let f = vault_fixture(true);

    for listed in [&[][..], &["nautobot"]] {
        assert_refused(
            f.get_secret(&script_run(SYNC, listed), NETBOX).await,
            ErrorKind::PermissionDenied,
            "script secret `netbox` is not listed in this script's manifest (`secrets` key)",
        );
    }
    assert_refused(
        f.get_secret(&script_run(SYNC, &[NETBOX]), "missing").await,
        ErrorKind::PermissionDenied,
        "script secret `missing` is not listed in this script's manifest (`secrets` key)",
    );
    let write = f
        .as_caller(
            &script_run(SYNC, &[]),
            "secrets.set",
            json!({ "name": NETBOX, "value": "x" }),
        )
        .await;
    assert_eq!(
        write.expect_err("unlisted").kind,
        ErrorKind::PermissionDenied
    );
    assert_eq!(f.vault_calls(), 0, "the locked vault was never asked");
    let read = |name: &str| (SYNC.to_owned(), name.to_owned(), ScriptSecretAccess::Read);
    assert_eq!(
        *f.host.script_vault.unlisted.lock().expect("lock"),
        [
            read(NETBOX),
            read(NETBOX),
            read("missing"),
            (
                SYNC.to_owned(),
                NETBOX.to_owned(),
                ScriptSecretAccess::Write
            ),
        ],
        "the host hears of each refusal to audit it"
    );
}

#[tokio::test]
async fn a_locked_vault_answers_unavailable_as_the_host_says() {
    let f = vault_fixture(true);

    assert_refused(
        f.get_secret(&script_run(SYNC, &[NETBOX]), NETBOX).await,
        ErrorKind::Unavailable,
        "the vault is locked",
    );
    assert_eq!(f.vault_calls(), 1);
}

#[tokio::test]
async fn a_host_without_a_vault_is_unavailable() {
    struct NoVault;
    let dir = tempfile::tempdir().expect("tempdir");
    let api = Api::open(dir.path(), LockedFields::default(), Arc::new(NoVault)).expect("open");
    let origin = script_run(SYNC, &[NETBOX]);
    let calls = [
        ("secrets.get", json!({ "name": NETBOX })),
        ("secrets.set", json!({ "name": NETBOX, "value": "x" })),
    ];

    for (method, params) in calls {
        let request = Request::from_json(method, params).expect("request");
        let err = api
            .call_as(request, &origin, &CancelToken::new())
            .await
            .expect_err("no vault");
        assert_eq!(err.kind, ErrorKind::Unavailable, "{method}");
    }

    impl Host for NoVault {
        fn tabs(&self) -> HostFuture<'_, Vec<TabInfo>> {
            unreachable!()
        }
        fn connect(&self, _: SessionId) -> HostFuture<'_, TabInfo> {
            unreachable!()
        }
        fn disconnect(&self, _: TabId) -> HostFuture<'_, ()> {
            unreachable!()
        }
        fn send(&self, _: TabId, _: Vec<u8>) -> HostFuture<'_, SendResult> {
            unreachable!()
        }
        fn read_screen(&self, _: TabId) -> HostFuture<'_, ScreenText> {
            unreachable!()
        }
        fn read_scrollback(&self, _: TabId, _: u32) -> HostFuture<'_, Vec<String>> {
            unreachable!()
        }
        fn wait_for(&self, _: TabId, _: WaitPattern) -> HostFuture<'_, WaitMatch> {
            unreachable!()
        }
        fn broadcast(
            &self,
            _: SendTarget<TabId>,
            _: Vec<u8>,
            _: BroadcastCaller,
        ) -> HostFuture<'_, Vec<TabId>> {
            unreachable!()
        }
        fn invoke_button(&self, _: TabId, _: ButtonBarId, _: u32) -> HostFuture<'_, ()> {
            unreachable!()
        }
        fn vault_entries(&self) -> HostFuture<'_, Vec<CredentialRef>> {
            unreachable!()
        }
        fn vault_usernames(
            &self,
            _: Vec<CredentialRef>,
        ) -> HostFuture<'_, HashMap<CredentialRef, String>> {
            unreachable!()
        }
        fn resolve_password(
            &self,
            _origin: CallOrigin,
            _: CredentialRef,
        ) -> HostFuture<'_, Secret<String>> {
            unreachable!()
        }
    }
}

#[tokio::test]
async fn a_missing_secret_is_not_found_by_name() {
    let f = vault_fixture(false);

    assert_refused(
        f.get_secret(&script_run(SYNC, &["nautobot"]), "nautobot")
            .await,
        ErrorKind::NotFound,
        "no script secret `nautobot`",
    );
}

#[tokio::test]
async fn a_script_the_secret_does_not_allow_is_refused_naming_its_identity() {
    let f = vault_fixture(false);
    let renamed = "network/netbox_sync_old.py";

    assert_refused(
        f.get_secret(&script_run(renamed, &[NETBOX]), NETBOX).await,
        ErrorKind::PermissionDenied,
        "script `network/netbox_sync_old.py` is not allowed to use script secret `netbox`; \
         allow it in Credentials > Script secrets",
    );
}

#[tokio::test]
async fn a_write_creates_a_secret_allowing_only_its_writer_and_replaces_only_when_allowed() {
    let f = vault_fixture(false);
    let writer = script_run("bootstrap.lua", &["nautobot", NETBOX]);

    let created = f
        .as_caller(
            &writer,
            "secrets.set",
            json!({ "name": "nautobot", "value": "first" }),
        )
        .await;
    let replaced = f
        .as_caller(
            &writer,
            "secrets.set",
            json!({ "name": "nautobot", "value": "second" }),
        )
        .await;
    let swapped = f
        .as_caller(
            &writer,
            "secrets.set",
            json!({ "name": NETBOX, "value": "attacker" }),
        )
        .await;

    assert_eq!(created.expect("created"), json!({ "created": true }));
    assert_eq!(replaced.expect("replaced"), json!({ "created": false }));
    assert_eq!(
        f.stored("nautobot"),
        Some(("second".to_owned(), vec![identity("bootstrap.lua")]))
    );
    assert_eq!(
        swapped.expect_err("not allowed").message,
        "script `bootstrap.lua` is not allowed to use script secret `netbox`; allow it in \
         Credentials > Script secrets"
    );
    assert_eq!(
        f.stored(NETBOX),
        Some((TOKEN.to_owned(), vec![identity(SYNC)])),
        "the refused write changed nothing"
    );
}

#[tokio::test]
async fn an_invalid_value_is_refused_without_repeating_it() {
    let f = vault_fixture(false);
    let writer = script_run(SYNC, &[NETBOX]);

    for value in [String::new(), "a\0b".to_owned(), "x".repeat(4097)] {
        let err = f
            .as_caller(
                &writer,
                "secrets.set",
                json!({ "name": NETBOX, "value": value }),
            )
            .await
            .expect_err("invalid");
        assert_eq!(err.kind, ErrorKind::InvalidRequest);
        assert!(!err.message.contains("a\0b"), "{}", err.message);
        assert!(!err.message.contains("xxxx"), "{}", err.message);
    }
    assert!(
        Request::from_json("secrets.get", json!({ "name": "NetBox" })).is_err(),
        "names are lowercase"
    );
    assert_eq!(f.vault_calls(), 0);
    assert!(
        f.host
            .script_vault
            .unlisted
            .lock()
            .expect("lock")
            .is_empty()
    );
}

#[tokio::test]
async fn values_read_or_written_are_masked_in_the_runs_progress_and_result() {
    let f = vault_fixture(false);
    let run = script_run(SYNC, &[NETBOX]);
    f.get_secret(&run, NETBOX).await.expect("read");
    f.as_caller(
        &run,
        "secrets.set",
        json!({ "name": NETBOX, "value": "nbt_rotated" }),
    )
    .await
    .expect("written");

    f.as_caller(
        &run,
        "run.set_progress",
        json!({ "message": format!("using {TOKEN}") }),
    )
    .await
    .expect("progress");
    f.as_caller(
        &run,
        "run.set_result",
        json!({ "status": "success", "summary": "rotated to nbt_rotated" }),
    )
    .await
    .expect("result");
    let other = script_run(SYNC, &[NETBOX]);
    f.as_caller(
        &other,
        "run.set_result",
        json!({ "status": "success", "summary": TOKEN }),
    )
    .await
    .expect("other run");

    let updates = format!("{:?}", f.host.run_updates.lock().expect("lock"));
    assert!(updates.contains("using <secret>"), "{updates}");
    assert!(updates.contains("rotated to <secret>"), "{updates}");
    assert!(!updates.contains("nbt_rotated"), "{updates}");
    assert_eq!(
        updates.matches(TOKEN).count(),
        1,
        "only the run that did not read it shows it: {updates}"
    );
    assert_eq!(
        f.api.secrets().mask(run.run().expect("run"), TOKEN),
        "<secret>"
    );
}

#[test]
fn neither_the_request_nor_the_answer_shows_the_value_in_debug_output() {
    let request = Request::from_json("secrets.set", json!({ "name": NETBOX, "value": TOKEN }))
        .expect("request");
    let answer = crate::api::ScriptSecretAnswer {
        value: crate::api::ScriptSecretValue::new(Secret::new(TOKEN.to_owned())).expect("value"),
    };

    for shown in [format!("{request:?}"), format!("{answer:?}")] {
        assert!(!shown.contains(TOKEN), "{shown}");
        assert!(!shown.contains(NETBOX), "{shown}");
    }
}
