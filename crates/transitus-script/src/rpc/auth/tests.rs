use std::cell::RefCell;

use super::*;
use crate::api::{NoParams, ProfileKind, ProfileRequest, SessionRequest, SetDefaultProfileRequest};

/// The keyring entry of an earlier version: present or not, or failing.
struct Legacy(RefCell<Result<bool, ()>>);

impl LegacyTokenStore for Legacy {
    fn remove(&self) -> Result<bool, AuthError> {
        let stored = self.0.replace(Ok(false));
        stored.map_err(|()| AuthError::Keyring("locked".into()))
    }
}

fn authenticator() -> Authenticator {
    Authenticator::new(BearerToken::generate().expect("token"))
}

#[test]
fn each_process_gets_a_fresh_token_and_the_stored_one_of_an_earlier_version_goes() {
    let stored = Legacy(RefCell::new(Ok(true)));

    let first = BearerToken::for_this_process(&stored).expect("first start");
    let second = BearerToken::for_this_process(&stored).expect("second start");
    let keyring_down =
        BearerToken::for_this_process(&Legacy(RefCell::new(Err(())))).expect("still starts");

    assert_eq!(*stored.0.borrow(), Ok(false), "removed at the first start");
    assert_ne!(first.expose(), second.expose());
    assert_ne!(keyring_down.expose(), second.expose());
    assert_eq!(first.expose().len(), SECRET_BYTES * 2);
}

#[test]
fn the_handoff_admits_only_the_named_process_or_executable() {
    let me = std::process::id();
    let exe = process_image(me).expect("own executable");
    let elsewhere = exe.with_file_name("not-this-program.exe");

    assert!(OwnerHandoff::Process(me).admits(Some(me)));
    assert!(!OwnerHandoff::Process(me).admits(Some(me + 1)));
    assert!(!OwnerHandoff::Process(me).admits(None));
    assert!(OwnerHandoff::Executable(exe.clone()).admits(Some(me)));
    assert!(!OwnerHandoff::Executable(exe).admits(None));
    assert!(!OwnerHandoff::Executable(elsewhere).admits(Some(me)));
    assert!(!OwnerHandoff::Nobody.admits(Some(me)));
}

#[test]
fn tokens_never_show_in_debug_output() {
    let owner = BearerToken::generate().expect("token");
    let auth = Authenticator::new(BearerToken::generate().expect("token"));
    let scoped = auth
        .issue_scoped(&[Scope::SessionsRead], Duration::from_secs(60))
        .expect("issue");

    assert!(!format!("{owner:?}").contains(owner.expose()));
    assert!(!format!("{scoped:?}").contains(scoped.expose()));
}

#[test]
fn only_the_exact_bearer_token_authenticates_as_owner() {
    let owner = BearerToken::generate().expect("token");
    let text = owner.expose().to_owned();
    let auth = Authenticator::new(owner);
    let mut wrong = text.clone().into_bytes();
    wrong[0] = if wrong[0] == b'0' { b'1' } else { b'0' };

    assert_eq!(auth.authenticate(&text), Some(Principal::Owner));
    assert_eq!(
        auth.authenticate(&String::from_utf8(wrong).expect("utf8")),
        None
    );
    assert_eq!(auth.authenticate(&text[..10]), None);
    assert_eq!(auth.authenticate(""), None);
}

#[test]
fn a_scoped_token_allows_only_its_scopes() {
    let auth = authenticator();
    let token = auth
        .issue_scoped(&[Scope::SessionsRead], Duration::from_secs(60))
        .expect("issue");

    let principal = auth.authenticate(token.expose()).expect("valid");

    assert_eq!(
        auth.authorize(&principal, Some(Scope::SessionsRead)),
        Ok(())
    );
    assert_eq!(
        auth.authorize(&principal, Some(Scope::SessionsWrite)),
        Err(Denial::MissingScope(Scope::SessionsWrite))
    );
    assert_eq!(auth.authorize(&principal, None), Ok(()));
    assert_eq!(auth.scopes(&principal), vec![Scope::SessionsRead]);
}

#[test]
fn a_scoped_token_with_a_wrong_secret_or_unknown_id_is_rejected() {
    let auth = authenticator();
    let token = auth
        .issue_scoped(&[Scope::SessionsRead], Duration::from_secs(60))
        .expect("issue");
    let (id, _) = token.expose().split_once('.').expect("format");

    assert_eq!(auth.authenticate(&format!("{id}.{}", "0".repeat(64))), None);
    assert_eq!(auth.authenticate(&format!("{}.x", "f".repeat(32))), None);
}

#[test]
fn revoked_and_expired_scoped_tokens_stop_working_for_an_open_connection() {
    let auth = authenticator();
    let revoked = auth
        .issue_scoped(&[Scope::SessionsRead], Duration::from_secs(60))
        .expect("issue");
    let short = auth
        .issue_scoped(&[Scope::SessionsRead], Duration::from_millis(1))
        .expect("issue");
    let revoked_principal = auth.authenticate(revoked.expose()).expect("valid");

    auth.revoke(revoked.id());
    std::thread::sleep(Duration::from_millis(5));

    assert_eq!(
        auth.authorize(&revoked_principal, None),
        Err(Denial::Expired)
    );
    assert_eq!(auth.authenticate(revoked.expose()), None);
    assert_eq!(auth.authenticate(short.expose()), None);
}

#[test]
fn a_run_forgets_its_typed_secrets_when_its_token_is_revoked_or_expires() {
    let auth = authenticator();
    let secrets = Arc::new(RunSecrets::new());
    auth.forget_runs_in(secrets.clone());
    let (revoked, expired, live) = (RunKey::generate(), RunKey::generate(), RunKey::generate());
    let issue = |run: &RunKey, ttl| {
        auth.issue_scoped_for(
            &[Scope::UiPrompt],
            ttl,
            RunClaims::new("sudo.py", true, run.clone()),
        )
        .expect("issue")
    };
    // The secrets are kept before any token is issued: the 1 ms token can expire and be
    // dropped by the next issue, and a secret kept after that would never be forgotten.
    for run in [&revoked, &expired, &live] {
        let typed = crate::api::SecretValue::new(Secret::new("hunter2".to_owned()));
        secrets.keep(run, vec![typed]).expect("kept");
    }
    let token = issue(&revoked, Duration::from_secs(60));
    issue(&expired, Duration::from_millis(1));
    issue(&live, Duration::from_secs(60));

    auth.revoke(token.id());
    std::thread::sleep(Duration::from_millis(5));
    assert_eq!(auth.authenticate("unknown.token"), None);

    assert_eq!(secrets.held(&revoked), 0, "revoked");
    assert_eq!(
        secrets.held(&expired),
        0,
        "expired, noticed at the next lookup"
    );
    assert_eq!(secrets.held(&live), 1, "a live run keeps its own");
}

#[test]
fn scoped_tokens_need_a_scope_a_bounded_lifetime_and_a_free_slot() {
    let auth = authenticator();
    let hour = Duration::from_secs(3600);

    assert!(matches!(
        auth.issue_scoped(&[], hour),
        Err(AuthError::InvalidGrant)
    ));
    assert!(matches!(
        auth.issue_scoped(&[Scope::TabsRead], Duration::ZERO),
        Err(AuthError::InvalidGrant)
    ));
    assert!(matches!(
        auth.issue_scoped(&[Scope::TabsRead], MAX_SCOPED_TTL + hour),
        Err(AuthError::InvalidGrant)
    ));
    for _ in 0..MAX_SCOPED_TOKENS {
        auth.issue_scoped(&[Scope::TabsRead], hour).expect("issue");
    }
    assert!(matches!(
        auth.issue_scoped(&[Scope::TabsRead], hour),
        Err(AuthError::TooManyTokens)
    ));
}

#[test]
fn reads_and_writes_need_different_scopes() {
    let id = transitus_core::model::SessionId::random();
    let get = Request::GetSession(SessionRequest { id });
    let delete = Request::DeleteSession(SessionRequest { id });

    assert_eq!(Scope::required_for(&get), Some(Scope::SessionsRead));
    assert_eq!(
        Scope::required_for(&Request::GetEffectiveSession(SessionRequest { id })),
        Some(Scope::SessionsRead)
    );
    assert_eq!(Scope::required_for(&delete), Some(Scope::SessionsWrite));
    assert_eq!(Scope::required_for(&Request::Version(NoParams {})), None);
    let read = Request::GetProfile(ProfileRequest {
        kind: ProfileKind::Color,
        id: uuid::Uuid::nil(),
    });
    let write = Request::SetDefaultProfile(SetDefaultProfileRequest {
        kind: ProfileKind::Color,
        id: None,
    });
    assert_eq!(Scope::required_for(&read), Some(Scope::SessionsRead));
    assert_eq!(Scope::required_for(&write), Some(Scope::ProfilesWrite));
    assert_eq!(
        serde_json::to_value(Scope::ALL).expect("json"),
        serde_json::json!([
            "sessions:read",
            "sessions:write",
            "profiles:write",
            "tabs:read",
            "tabs:write",
            "tabs:exec",
            "vault:list",
            "credentials:write",
            "credentials:assign",
            "secrets:read",
            "secrets:write",
            "export:write",
            "import:write",
            "tabs:forward",
            "ui:prompt",
            "tabs:any",
            "tabs:local"
        ])
    );
}

#[test]
fn each_forward_call_needs_the_forward_scope_and_no_other() {
    for (method, params) in [
        ("tabs.forwards", serde_json::json!({ "tab": 1 })),
        (
            "tabs.add_forward",
            serde_json::json!({
                "tab": 1,
                "forward": { "kind": "local", "remote_host": "db", "remote_port": 5432 },
            }),
        ),
        (
            "tabs.remove_forward",
            serde_json::json!({ "tab": 1, "id": 2 }),
        ),
    ] {
        let request = Request::from_json(method, params).expect("request");

        assert_eq!(
            Scope::required_for(&request),
            Some(Scope::TabsForward),
            "{method}"
        );
    }
    assert_eq!(Scope::TabsForward.as_str(), "tabs:forward");
}

#[test]
fn writing_an_export_needs_the_export_scope() {
    let request = Request::from_json(
        "export.write",
        serde_json::json!({ "path": "/x", "passphrase": "sec_00000000000000000000000000000000" }),
    )
    .expect("request");

    assert_eq!(Scope::required_for(&request), Some(Scope::ExportWrite));
}

#[test]
fn importing_a_file_needs_the_import_scope_even_for_a_preview() {
    for mode in ["preview", "apply"] {
        let request = Request::from_json(
            "import.apply",
            serde_json::json!({ "path": "/x", "mode": mode,
                                "passphrase": "sec_00000000000000000000000000000000" }),
        )
        .expect("request");

        assert_eq!(
            Scope::required_for(&request),
            Some(Scope::ImportWrite),
            "{mode}"
        );
    }
    assert_eq!(Scope::ImportWrite.as_str(), "import:write");
}

#[test]
fn finding_vault_entries_by_label_needs_vault_list() {
    let request =
        Request::from_json("vault.find", serde_json::json!({ "labels": ["a"] })).expect("request");

    assert_eq!(Scope::required_for(&request), Some(Scope::VaultList));
}

#[test]
fn changing_vault_entry_tags_needs_credentials_write_which_no_other_scope_includes() {
    let id = transitus_core::model::CredentialRef::random().0.to_string();
    let set = Request::from_json(
        "vault.set_tags",
        serde_json::json!({ "id": id, "tags": ["core"] }),
    )
    .expect("set");
    let clear =
        Request::from_json("vault.clear_tags", serde_json::json!({ "id": id })).expect("clear");
    let auth = authenticator();
    let others: Vec<Scope> = Scope::ALL
        .into_iter()
        .filter(|scope| *scope != Scope::CredentialsWrite)
        .collect();
    let without = auth
        .issue_scoped(&others, Duration::from_secs(60))
        .expect("token");
    let with = auth
        .issue_scoped(&[Scope::CredentialsWrite], Duration::from_secs(60))
        .expect("token");
    let (without, with) = (principal_of(&auth, &without), principal_of(&auth, &with));

    for request in [&set, &clear] {
        let needed = Scope::required_for(request);
        assert_eq!(
            needed,
            Some(Scope::CredentialsWrite),
            "{}",
            request.method()
        );
        assert_eq!(
            auth.authorize(&without, needed),
            Err(Denial::MissingScope(Scope::CredentialsWrite))
        );
        assert_eq!(auth.authorize(&with, needed), Ok(()));
    }
    assert_eq!(Scope::CredentialsWrite.as_str(), "credentials:write");
}

#[test]
fn reading_and_writing_script_secrets_need_their_own_scopes() {
    let get =
        Request::from_json("secrets.get", serde_json::json!({ "name": "netbox" })).expect("get");
    let set = Request::from_json(
        "secrets.set",
        serde_json::json!({ "name": "netbox", "value": "v" }),
    )
    .expect("set");

    assert_eq!(Scope::required_for(&get), Some(Scope::SecretsRead));
    assert_eq!(Scope::required_for(&set), Some(Scope::SecretsWrite));
    let auth = authenticator();
    let reader = auth
        .issue_scoped(&[Scope::SecretsRead], Duration::from_secs(60))
        .expect("token");
    let principal = principal_of(&auth, &reader);
    assert_eq!(
        auth.authorize(&principal, Scope::required_for(&get)),
        Ok(())
    );
    assert_eq!(
        auth.authorize(&principal, Scope::required_for(&set)),
        Err(Denial::MissingScope(Scope::SecretsWrite))
    );
}

#[test]
fn claims_without_a_script_or_secrets_reach_none_and_claims_with_them_carry_both() {
    let auth = authenticator();
    let ttl = Duration::from_secs(60);
    let script = ScriptIdentity::parse("network/netbox_sync.py").expect("identity");
    let names = ["nautobot", "netbox", "netbox"]
        .map(|name| ScriptSecretName::parse(name).expect("name"))
        .to_vec();
    let bare = auth
        .issue_scoped_for(
            &[Scope::SecretsRead],
            ttl,
            RunClaims::new("job.py", true, RunKey::generate()),
        )
        .expect("bare");
    let full = auth
        .issue_scoped_for(
            &[Scope::SecretsRead],
            ttl,
            RunClaims::new("job.py", true, RunKey::generate())
                .with_script(Some(script.clone()))
                .with_secrets(names),
        )
        .expect("full");

    let bare = auth.origin_of(&principal_of(&auth, &bare)).expect("origin");
    let full = auth.origin_of(&principal_of(&auth, &full)).expect("origin");

    assert_eq!(bare.script(), None);
    assert!(bare.script_secrets().is_empty());
    assert_eq!(full.script(), Some(&script));
    let listed: Vec<&str> = full
        .script_secrets()
        .iter()
        .map(ScriptSecretName::as_str)
        .collect();
    assert_eq!(listed, ["nautobot", "netbox"]);
}

#[test]
fn running_a_command_needs_tabs_exec_not_tabs_write() {
    let request = Request::from_json(
        "tabs.run_command",
        serde_json::json!({ "tab": 1, "command": "uptime", "timeout_ms": 1000 }),
    )
    .expect("request");

    assert_eq!(Scope::required_for(&request), Some(Scope::TabsExec));
    assert_eq!(Scope::TabsExec.as_str(), "tabs:exec");
}

#[test]
fn every_ui_method_needs_ui_prompt() {
    let mut ui_methods = 0;
    for info in Request::METHODS
        .iter()
        .filter(|info| info.namespace() == "ui")
    {
        let params = match info.function() {
            "select" | "checklist" => serde_json::json!({ "options": [{ "value": "a" }] }),
            "choose" => serde_json::json!({ "buttons": [{ "value": "a" }, { "value": "b" }] }),
            "form" => serde_json::json!({ "fields": [{ "name": "a", "type": "string" }] }),
            _ => serde_json::Value::Null,
        };
        let request = Request::from_json(info.name, params).expect(info.name);
        assert_eq!(
            Scope::required_for(&request),
            Some(Scope::UiPrompt),
            "{}",
            info.name
        );
        ui_methods += 1;
    }
    assert_eq!(ui_methods, 7);
}

#[test]
fn every_scope_round_trips_through_its_wire_name() {
    assert_eq!(Scope::ALL.len(), 17);
    assert_eq!(
        serde_json::from_value::<Scope>(serde_json::json!("tabs:local")).expect("parse"),
        Scope::TabsLocal
    );
    for scope in Scope::ALL {
        let json = serde_json::to_value(scope).expect("json");
        assert_eq!(json, scope.as_str());
        assert_eq!(serde_json::from_value::<Scope>(json).expect("parse"), scope);
    }
}

#[test]
fn the_bucket_allows_a_burst_then_refills_at_the_sustained_rate() {
    let start = Instant::now();
    let mut bucket = TokenBucket::new(
        RateLimit {
            per_second: 2,
            burst: 3,
        },
        start,
    );

    assert!((0..3).all(|_| bucket.try_take(start)));
    assert!(!bucket.try_take(start));
    assert!(bucket.try_take(start + Duration::from_millis(500)));
    assert!(!bucket.try_take(start + Duration::from_millis(500)));
    assert!(bucket.try_take(start + Duration::from_secs(60)));
}

fn principal_of(auth: &Authenticator, token: &ScopedToken) -> Principal {
    auth.authenticate(token.expose()).expect("authenticates")
}

#[test]
fn a_scoped_token_yields_the_origin_it_was_issued_for_until_it_is_revoked() {
    let auth = Authenticator::new(BearerToken::generate().expect("token"));
    let run = RunKey::generate();
    let claims = RunClaims::new("job.py", false, run.clone());

    let token = auth
        .issue_scoped_for(&[Scope::UiPrompt], Duration::from_secs(60), claims)
        .expect("issue");
    let principal = principal_of(&auth, &token);

    assert_eq!(
        auth.origin_of(&principal),
        Some(
            CallOrigin::new("job.py", false)
                .with_run(run)
                .with_tab_access(TabAccess::Unbound)
                .with_local_shells(LocalShellAccess::Refused)
                .with_credential_access(CredentialAccess::Scoped { assign: false })
        )
    );
    auth.revoke(token.id());
    assert_eq!(auth.origin_of(&principal), None);
}

#[test]
fn tokens_issued_without_claims_are_nameless_attended_and_never_share_a_run() {
    let auth = Authenticator::new(BearerToken::generate().expect("token"));
    let issue = || {
        auth.issue_scoped(&[Scope::UiPrompt], Duration::from_secs(60))
            .expect("issue")
    };
    let (first, second) = (issue(), issue());

    let first = auth.origin_of(&principal_of(&auth, &first)).expect("live");
    let second = auth.origin_of(&principal_of(&auth, &second)).expect("live");

    assert_eq!((first.label(), first.attended()), ("", true));
    assert!(first.run().is_some() && second.run().is_some());
    assert_ne!(first.run(), second.run());
    assert_eq!(first.tab_access(), TabAccess::Unbound);
}

#[test]
fn a_tokens_tab_binding_lives_on_the_server_side_grant() {
    let auth = Authenticator::new(BearerToken::generate().expect("token"));
    let bound = |tab: u64, scopes: &[Scope]| {
        let claims = RunClaims::new("job.py", false, RunKey::generate()).with_tab(Some(TabId(tab)));
        auth.issue_scoped_for(scopes, Duration::from_secs(60), claims)
            .expect("issue")
    };
    let (a, b) = (bound(1, &[Scope::TabsWrite]), bound(2, &[Scope::TabsWrite]));
    let any = bound(1, &[Scope::TabsWrite, Scope::TabsAny]);
    let (pa, pb, pany) = (
        principal_of(&auth, &a),
        principal_of(&auth, &b),
        principal_of(&auth, &any),
    );
    let access =
        |principal: &Principal| auth.origin_of(principal).map(|origin| origin.tab_access());

    assert_eq!(access(&pa), Some(TabAccess::Bound(TabId(1))));
    assert_eq!(access(&pb), Some(TabAccess::Bound(TabId(2))));
    assert_eq!(access(&pany), Some(TabAccess::Any));
    auth.revoke(a.id());
    assert_eq!(access(&pa), None, "a revoked token has no origin");
    assert_eq!(access(&pb), Some(TabAccess::Bound(TabId(2))));
}

#[test]
fn only_a_token_holding_tabs_local_reaches_local_shells() {
    let auth = Authenticator::new(BearerToken::generate().expect("token"));
    let reach = |scopes: &[Scope]| {
        let token = auth
            .issue_scoped(scopes, Duration::from_secs(60))
            .expect("issue");
        auth.origin_of(&principal_of(&auth, &token))
            .map(|origin| origin.local_shells())
    };

    assert_eq!(reach(&[Scope::TabsWrite]), Some(LocalShellAccess::Refused));
    assert_eq!(
        reach(&[Scope::TabsWrite, Scope::TabsLocal]),
        Some(LocalShellAccess::Allowed)
    );
    assert_eq!(
        auth.origin_of(&Principal::Owner)
            .map(|origin| origin.local_shells()),
        Some(LocalShellAccess::Allowed)
    );
}

#[test]
fn the_owner_holds_tabs_any_and_no_method_needs_it() {
    let auth = Authenticator::new(BearerToken::generate().expect("token"));

    assert!(auth.scopes(&Principal::Owner).contains(&Scope::TabsAny));
    assert_eq!(
        auth.origin_of(&Principal::Owner).map(|o| o.tab_access()),
        Some(TabAccess::Any)
    );
    for info in Request::METHODS {
        let Ok(request) = Request::from_json(info.name, serde_json::Value::Null) else {
            continue;
        };
        let needed = Scope::required_for(&request);
        assert_ne!(needed, Some(Scope::TabsAny), "{}", info.name);
        assert_ne!(needed, Some(Scope::TabsLocal), "{}", info.name);
    }
}

#[test]
fn an_owner_without_a_say_is_anonymous_and_attended() {
    let auth = Authenticator::new(BearerToken::generate().expect("token"));

    assert_eq!(
        auth.origin_of(&Principal::Owner),
        Some(CallOrigin::anonymous())
    );
}

#[test]
fn claim_labels_are_cut_and_cleaned_but_only_plain_labels_are_valid() {
    let long = "x".repeat(MAX_LABEL_CHARS + 5);

    let claims = RunClaims::new(&format!("a\nb{long}"), true, RunKey::generate());

    assert_eq!(claims.label.chars().count(), MAX_LABEL_CHARS);
    assert!(claims.label.starts_with("a b"));
    assert!(RunClaims::label_is_valid("deploy.py"));
    assert!(RunClaims::label_is_valid(&"x".repeat(MAX_LABEL_CHARS)));
    assert!(!RunClaims::label_is_valid(&long));
    assert!(!RunClaims::label_is_valid("a\tb"));
}
