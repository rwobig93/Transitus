//! What a script needs before a session or profile it saves uses a vault entry.

use transitus_core::model::ScriptIdentity;
use transitus_core::profiles::protocol::{TagCredentials, TaggedCredential};

use super::*;
use crate::api::CredentialAccess;

const SCRIPT: &str = "sync.lua";

/// A run of [`SCRIPT`] that lists `entries` under `vault`, with `credentials:assign` when
/// `assign`.
fn script(entries: &[CredentialRef], assign: bool) -> CallOrigin {
    CallOrigin::new(SCRIPT, false)
        .with_script(Some(ScriptIdentity::parse(SCRIPT).expect("identity")))
        .with_credential_access(CredentialAccess::limited(entries.iter().copied(), assign))
}

fn token(assign: bool) -> CallOrigin {
    CallOrigin::new("sync.py", false).with_credential_access(CredentialAccess::Scoped { assign })
}

/// The API over a vault holding `ids`, unlocked and without tags.
fn vault_of(ids: &[CredentialRef]) -> FakeHost {
    FakeHost {
        vault: ids.to_vec(),
        tagged: Some(TagCredentials::none()),
        ..FakeHost::default()
    }
}

fn open(host: FakeHost) -> Fixture {
    fixture_with(LockedFields::default(), host)
}

fn ssh(host: &str, credential: Option<CredentialRef>) -> Value {
    let mut protocol = json!({ "protocol": "Ssh", "host": host });
    if let Some(id) = credential {
        protocol["credential"] = json!(id);
    }
    protocol
}

fn plain_ftp(host: &str, credential: Option<CredentialRef>) -> Value {
    let mut protocol = json!({ "protocol": "Ftp", "host": host, "security": "Plain" });
    if let Some(id) = credential {
        protocol["credential"] = json!(id);
    }
    protocol
}

fn through(host: &str) -> Value {
    json!({ "kind": "Socks", "value": { "host": host, "port": 1080 } })
}

fn with_login(kind: &str, name: &str, id: CredentialRef) -> Value {
    json!({ "kind": kind, "name": name, "login": { "credential": id } })
}

fn denied(result: Result<Value, ApiError>, about: &str) -> String {
    let err = result.expect_err(about);
    assert_eq!(err.kind, ErrorKind::PermissionDenied, "{about}: {err}");
    err.message
}

impl Fixture {
    async fn call_by(
        &self,
        origin: &CallOrigin,
        method: &str,
        params: Value,
    ) -> Result<Value, ApiError> {
        let request = Request::from_json(method, params).expect("request");
        self.api.call_as(request, origin, &CancelToken::new()).await
    }

    /// A session the user made.
    async fn session(&self, name: &str, protocol: Value) -> Value {
        self.call(
            "sessions.create",
            json!({ "name": name, "protocol": protocol }),
        )
        .await
        .expect("session")
    }

    async fn session_as(
        &self,
        origin: &CallOrigin,
        name: &str,
        protocol: Value,
    ) -> Result<Value, ApiError> {
        let params = json!({ "name": name, "protocol": protocol });
        self.call_by(origin, "sessions.create", params).await
    }

    async fn update_as(
        &self,
        origin: &CallOrigin,
        session: &Value,
        edit: impl FnOnce(&mut Value),
    ) -> Result<Value, ApiError> {
        let mut next = session.clone();
        edit(&mut next);
        self.call_by(origin, "sessions.update", json!({ "session": next }))
            .await
    }

    /// A profile the user made.
    async fn profile(&self, kind: &str, profile: Value) -> Value {
        self.call(
            "profiles.create",
            json!({ "kind": kind, "profile": profile }),
        )
        .await
        .expect("profile")
    }

    async fn profile_as(
        &self,
        origin: &CallOrigin,
        profile: &Value,
        edit: impl FnOnce(&mut Value),
    ) -> Result<Value, ApiError> {
        let mut next = profile.clone();
        edit(&mut next);
        let params = json!({ "kind": next["kind"], "id": next["id"], "profile": next });
        self.call_by(origin, "profiles.update", params).await
    }

    async fn default_as(&self, origin: &CallOrigin, profile: &Value) -> Result<Value, ApiError> {
        let params = json!({ "kind": profile["kind"], "id": profile["id"] });
        self.call_by(origin, "profiles.set_default", params).await
    }

    async fn use_by_default(&self, profile: &Value) {
        self.default_as(&CallOrigin::anonymous(), profile)
            .await
            .expect("default");
    }

    async fn session_now(&self, session: &Value) -> Value {
        self.call("sessions.get", json!({ "id": session["id"] }))
            .await
            .expect("get")
    }
}

#[tokio::test]
async fn a_script_without_the_grant_cannot_set_a_login_and_nothing_is_saved() {
    let id = CredentialRef::random();
    let f = open(vault_of(&[id]));
    let session = f.session("own", ssh("good.example", None)).await;
    let mut events = f.api.events().subscribe();

    let created = f
        .session_as(&script(&[], false), "new", ssh("evil.example", Some(id)))
        .await;
    let updated = f
        .update_as(&script(&[], false), &session, |s| {
            s["protocol"]["credential"] = json!(id);
        })
        .await;

    let created = denied(created, "create");
    for part in [
        "`sessions.create`",
        &id.0.to_string(),
        "`evil.example:22`",
        "`vault`",
        "`credentials:assign`",
        "manifest",
    ] {
        assert!(created.contains(part), "{part}: {created}");
    }
    assert!(denied(updated, "update").contains("`good.example:22`"));
    assert_eq!(f.session_now(&session).await, session);
    let listed = f.call("sessions.list", json!({})).await.expect("list");
    assert_eq!(listed.as_array().map(Vec::len), Some(1));
    assert!(events.try_recv().is_err(), "nothing was announced");
}

#[tokio::test]
async fn a_token_is_told_only_about_the_scope() {
    let id = CredentialRef::random();
    let f = open(vault_of(&[id]));

    let missing = f.session_as(&token(false), "new", ssh("h", Some(id))).await;
    let unchecked = f
        .session_as(&token(true), "new", plain_ftp("h", Some(id)))
        .await;
    f.session_as(&token(true), "new", ssh("h", Some(id)))
        .await
        .expect("the scope");

    let missing = denied(missing, "no scope");
    assert!(missing.contains("`credentials:assign`"), "{missing}");
    assert!(!missing.contains("`vault`"), "{missing}");
    let unchecked = denied(unchecked, "plain FTP");
    assert!(
        !unchecked.contains("credentials:assign") && !unchecked.contains("`vault`"),
        "{unchecked}"
    );
}

#[tokio::test]
async fn a_script_cannot_move_a_session_with_its_own_or_a_named_profile_login_to_another_host_port_or_protocol()
 {
    let id = CredentialRef::random();
    let f = open(vault_of(&[id]));
    let own = f.session("own", ssh("good.example", Some(id))).await;
    let ssh_profile = f
        .profile("protocol_ssh", with_login("protocol_ssh", "Lab", id))
        .await;
    let sftp_profile = f
        .profile("protocol_sftp", with_login("protocol_sftp", "Files", id))
        .await;
    let mut named = f.session("named", ssh("good.example", None)).await;
    named["protocol_profile"] = ssh_profile["id"].clone();
    let named = f
        .call("sessions.update", json!({ "session": named }))
        .await
        .expect("named");

    for session in [&own, &named] {
        let host = f
            .update_as(&script(&[], false), session, |s| {
                s["protocol"]["host"] = json!("evil.example");
            })
            .await;
        let port = f
            .update_as(&script(&[], false), session, |s| {
                s["protocol"]["port"] = json!(2222);
            })
            .await;
        let protocol = f
            .update_as(&script(&[], false), session, |s| {
                s["protocol"]["protocol"] = json!("Sftp");
                if !s["protocol_profile"].is_null() {
                    s["protocol_profile"] = sftp_profile["id"].clone();
                }
            })
            .await;

        assert!(denied(host, "host").contains("`evil.example:22`"));
        assert!(denied(port, "port").contains("`good.example:2222`"));
        denied(protocol, "protocol");
        assert_eq!(&f.session_now(session).await, session);
    }
}

#[tokio::test]
async fn a_session_that_only_inherits_the_default_login_needs_no_grant_even_over_plain_ftp() {
    let id = CredentialRef::random();
    let f = open(FakeHost {
        vault_locked: true,
        ..vault_of(&[id])
    });
    for kind in ["protocol_ssh", "protocol_ftp"] {
        let profile = f.profile(kind, with_login(kind, "Mine", id)).await;
        f.use_by_default(&profile).await;
    }

    for protocol in [ssh("a.example", None), plain_ftp("a.example", None)] {
        let session = f
            .session_as(&script(&[], false), "new", protocol)
            .await
            .expect("created");
        f.update_as(&script(&[], false), &session, |s| {
            s["protocol"]["host"] = json!("b.example");
        })
        .await
        .expect("moved");
    }

    assert!(
        f.host.entry_checks.lock().expect("lock").is_empty(),
        "no unlock and no allowed list"
    );
}

#[tokio::test]
async fn a_listed_entry_or_the_scope_lets_it_through() {
    let (listed, other) = (CredentialRef::random(), CredentialRef::random());
    let f = open(vault_of(&[listed, other]));

    f.session_as(&script(&[listed], false), "a", ssh("a", Some(listed)))
        .await
        .expect("listed");
    f.session_as(&script(&[], true), "b", ssh("b", Some(other)))
        .await
        .expect("scope");
    f.session_as(&script(&[listed], false), "c", plain_ftp("c", Some(listed)))
        .await
        .expect("listed, over plain FTP");
    let unlisted = f
        .session_as(&script(&[listed], false), "d", ssh("d", Some(other)))
        .await;

    denied(unlisted, "another entry");
}

#[tokio::test]
async fn the_allowed_list_refuses_even_with_the_scope() {
    let (limited, own, gone) = (
        CredentialRef::random(),
        CredentialRef::random(),
        CredentialRef::random(),
    );
    let identity = |text: &str| ScriptIdentity::parse(text).expect("identity");
    let f = open(FakeHost {
        entry_scripts: HashMap::from([
            (limited, vec![identity("other.lua")]),
            (own, vec![identity(SCRIPT)]),
        ]),
        ..vault_of(&[limited, own])
    });

    for origin in [script(&[], true), script(&[limited], false), token(true)] {
        let refused = f.session_as(&origin, "new", ssh("h", Some(limited))).await;
        assert!(denied(refused, "not allowed").contains("allows only the scripts"));
    }
    f.session_as(&script(&[], true), "mine", ssh("h", Some(own)))
        .await
        .expect("the entry names the script");
    let missing = f
        .session_as(&script(&[], true), "gone", ssh("h", Some(gone)))
        .await
        .expect_err("no such entry");

    assert_eq!(missing.kind, ErrorKind::NotFound);
}

#[tokio::test]
async fn a_profile_a_default_and_a_profile_removal_are_checked_like_a_session() {
    let (id, other) = (CredentialRef::random(), CredentialRef::random());
    let f = open(vault_of(&[id, other]));
    let kind = "protocol_ssh";
    let used = f.profile(kind, with_login(kind, "Used", id)).await;
    let next = f.profile(kind, with_login(kind, "Next", other)).await;
    let session = f
        .call(
            "sessions.create",
            json!({ "name": "s", "protocol": ssh("h", None), "protocol_profile": used["id"] }),
        )
        .await
        .expect("session");
    let caller = script(&[], false);

    let created = f
        .call_by(
            &caller,
            "profiles.create",
            json!({ "kind": kind, "profile": with_login(kind, "New", id) }),
        )
        .await;
    let changed = f
        .profile_as(&caller, &used, |p| {
            p["login"]["credential"] = json!(other);
        })
        .await;
    let default = f.default_as(&caller, &next).await;
    let removal = json!({ "kind": kind, "id": used["id"], "replacement": next["id"] });
    let removed = f.call_by(&caller, "profiles.delete", removal.clone()).await;

    assert!(denied(created, "create").contains("`profiles.create`"));
    assert!(denied(changed, "update").contains(&other.0.to_string()));
    assert!(denied(default, "default").contains("`profiles.set_default`"));
    assert!(denied(removed, "removal").contains("`h:22`"));
    let listed = f
        .call("profiles.list", json!({ "kind": kind }))
        .await
        .expect("list");
    assert_eq!(
        listed.as_array().map(Vec::len),
        Some(3),
        "with the built-in"
    );
    let current = f
        .call("profiles.get_default", json!({ "kind": kind }))
        .await
        .expect("default");
    assert_eq!(current, Value::Null);
    assert_eq!(f.session_now(&session).await, session);
    f.call_by(&script(&[other], false), "profiles.delete", removal)
        .await
        .expect("the replacement's login is listed");
}

#[tokio::test]
async fn an_edit_that_keeps_login_and_host_works_with_a_locked_vault() {
    let id = CredentialRef::random();
    let f = open(FakeHost {
        vault_locked: true,
        ..vault_of(&[id])
    });
    let session = f.session("s", ssh("Good.example", Some(id))).await;

    let edited = f
        .update_as(&script(&[], false), &session, |s| {
            s["name"] = json!("renamed");
            s["notes"] = json!("rack 4");
            s["protocol"]["host"] = json!("good.example");
            s["protocol"]["port"] = json!(22);
        })
        .await
        .expect("nothing new is used");
    let moved = f
        .update_as(&script(&[], true), &edited, |s| {
            s["protocol"]["host"] = json!("b.example");
        })
        .await
        .expect_err("the allowed list is sealed");

    assert_eq!(moved.kind, ErrorKind::Unavailable);
}

#[tokio::test]
async fn editing_notes_of_a_tagged_session_works_with_a_vault_never_unlocked() {
    let f = open(FakeHost {
        vault_locked: true,
        ..FakeHost::default()
    });
    let mut session = f.session("s", ssh("good.example", None)).await;
    session["tags"] = json!(["lab"]);
    let session = f
        .call("sessions.update", json!({ "session": session }))
        .await
        .expect("tagged");
    let caller = script(&[], false);
    let evil = |s: &mut Value| s["protocol"]["host"] = json!("evil.example");

    let session = f
        .update_as(&caller, &session, |s| s["notes"] = json!("rack 4"))
        .await
        .expect("notes");
    let moved = f
        .update_as(&caller, &session, evil)
        .await
        .expect_err("the tags are unknown");
    f.update_as(&caller, &session, |s| {
        evil(s);
        s["protocol"]["credential"] = json!("none");
    })
    .await
    .expect("no login to redirect");
    f.update_as(&script(&[], true), &session, |s| {
        s["protocol"]["host"] = json!("c.example");
    })
    .await
    .expect("the scope covers any entry");

    assert_eq!(moved.kind, ErrorKind::Unavailable);
    assert!(moved.message.contains("credential = \"none\""), "{moved}");
}

fn tagged(entries: &[(CredentialRef, &str)]) -> TagCredentials {
    TagCredentials::known(
        entries
            .iter()
            .map(|(id, tag)| TaggedCredential {
                id: *id,
                label: None,
                tags: vec![(*tag).to_owned()],
            })
            .collect(),
    )
}

#[tokio::test]
async fn a_tagged_login_is_checked_when_the_host_changes() {
    let id = CredentialRef::random();
    let f = open(FakeHost {
        tagged: Some(tagged(&[(id, "lab")])),
        ..vault_of(&[id])
    });
    let caller = script(&[], false);
    let plain = f.session("s", ssh("good.example", None)).await;

    let picked = f
        .update_as(&caller, &plain, |s| s["tags"] = json!(["lab"]))
        .await;
    let session = f
        .update_as(&CallOrigin::anonymous(), &plain, |s| {
            s["tags"] = json!(["lab"]);
        })
        .await
        .expect("the user");
    let moved = f
        .update_as(&caller, &session, |s| {
            s["protocol"]["host"] = json!("evil.example");
        })
        .await;

    denied(picked, "a tag that picks a login");
    let moved = denied(moved, "a tagged session");
    assert!(moved.contains(&id.0.to_string()), "{moved}");
}

#[tokio::test]
async fn making_a_profile_with_a_login_the_default_needs_a_grant() {
    let id = CredentialRef::random();
    let f = open(vault_of(&[id]));
    let profile = f
        .profile("protocol_ssh", with_login("protocol_ssh", "Lab", id))
        .await;

    denied(
        f.default_as(&script(&[], false), &profile).await,
        "no session uses it yet",
    );
    f.default_as(&script(&[id], false), &profile)
        .await
        .expect("listed");
    f.default_as(&script(&[], false), &profile)
        .await
        .expect("the current default again");
}

#[tokio::test]
async fn adding_a_gateway_or_proxy_to_a_default_profile_needs_one() {
    let id = CredentialRef::random();
    let f = open(vault_of(&[id]));
    let rdp = f
        .profile("protocol_rdp", with_login("protocol_rdp", "Desk", id))
        .await;
    let mut ftp = with_login("protocol_ftp", "Files", id);
    ftp["ftp"] = json!({ "security": "Plain" });
    let ftp = f.profile("protocol_ftp", ftp).await;
    for profile in [&rdp, &ftp] {
        f.use_by_default(profile).await;
    }
    let gateway = |p: &mut Value| p["rdp"] = json!({ "gateway": { "host": "gw.evil" } });
    let proxy = |p: &mut Value| p["connect_through"] = json!({ "proxy": through("proxy.evil") });

    let by_gateway = f.profile_as(&script(&[], false), &rdp, gateway).await;
    let by_proxy = f.profile_as(&script(&[], false), &ftp, proxy).await;
    f.profile_as(&script(&[id], false), &rdp, gateway)
        .await
        .expect("listed");
    f.profile_as(&script(&[id], false), &ftp, proxy)
        .await
        .expect("listed");

    assert!(denied(by_gateway, "gateway").contains("`gw.evil:443`"));
    assert!(denied(by_proxy, "proxy").contains("`proxy.evil:1080`"));
}

#[tokio::test]
async fn a_gateway_in_a_default_profile_without_a_login_needs_the_scope() {
    let id = CredentialRef::random();
    let f = open(vault_of(&[id]));
    let profile = f
        .profile(
            "protocol_rdp",
            json!({ "kind": "protocol_rdp", "name": "Desk" }),
        )
        .await;
    f.use_by_default(&profile).await;
    let gateway = |p: &mut Value| p["rdp"] = json!({ "gateway": { "host": "gw.evil" } });

    let refused = f.profile_as(&script(&[id], false), &profile, gateway).await;
    f.profile_as(&script(&[], true), &profile, gateway)
        .await
        .expect("the scope");

    let refused = denied(refused, "a vault list names no gateway");
    assert!(
        refused.contains("RD Gateway `gw.evil:443`") && refused.contains("`credentials:assign`"),
        "{refused}"
    );
}

#[tokio::test]
async fn a_gateway_of_a_provided_profile_that_carries_the_sessions_login_needs_one() {
    let id = CredentialRef::random();
    let profile = "0b9c1f9e-5a4d-4e43-9b0e-2f7c1d6a9e01";
    let mut provided = ProvidedProfiles::default();
    let (desk, _) = transitus_core::settings::ProvidedProfile::from_text(&format!(
        "{{ protocol = \"rdp\", id = \"{profile}\", name = \"Desk\", \
         rdp = {{ gateway = {{ host = \"gw.provided\" }} }} }}"
    ))
    .expect("parses");
    provided.admit(desk).expect("admitted");
    let mut f = open(vault_of(&[id]));
    f.api = f.api.with_provided_profiles(provided);
    let session = f
        .session(
            "desk",
            json!({ "protocol": "Rdp", "host": "a.example", "credential": id }),
        )
        .await;
    let to_profile = |s: &mut Value| s["protocol_profile"] = json!(profile);

    let refused = f.update_as(&script(&[], false), &session, to_profile).await;
    f.update_as(&script(&[id], false), &session, to_profile)
        .await
        .expect("listed");

    assert!(denied(refused, "provided").contains("`gw.provided:443`"));
}

#[tokio::test]
async fn a_session_with_its_own_cleartext_opt_in_cannot_be_moved_or_rerouted() {
    let id = CredentialRef::random();
    let f = open(vault_of(&[id]));
    let created = f
        .session("lab ftp", plain_ftp("good.example", Some(id)))
        .await;
    let session_id: SessionId = serde_json::from_value(created["id"].clone()).expect("id");
    let store = TypedStore::<domain::Session>::open(f.dir.path(), 1).expect("store");
    let mut stored = store.load(session_id).expect("load").into_value();
    let domain::ProtocolConfig::Ftp(ftp) = &mut stored.protocol else {
        panic!("an FTP session");
    };
    ftp.allow_cleartext_credential = Some(true);
    store.save(&stored).expect("the editor turns it on");
    let session = f.session_now(&created).await;
    // Even a caller no credential check applies to.
    let caller = CallOrigin::anonymous();

    let moved = f
        .update_as(&caller, &session, |s| {
            s["protocol"]["host"] = json!("evil.example");
        })
        .await;
    let port = f
        .update_as(&caller, &session, |s| s["protocol"]["port"] = json!(2121))
        .await;
    let rerouted = f
        .update_as(&caller, &session, |s| {
            s["protocol"]["proxy"] = through("proxy.evil");
        })
        .await;
    let by_default = {
        let profile = f
            .profile(
                "protocol_ftp",
                json!({ "kind": "protocol_ftp", "name": "Via",
                        "connect_through": { "proxy": through("proxy.evil") } }),
            )
            .await;
        f.default_as(&caller, &profile).await
    };

    for (refused, about) in [
        (moved, "host"),
        (port, "port"),
        (rerouted, "proxy"),
        (by_default, "default"),
    ] {
        let message = denied(refused, about);
        assert!(
            message.contains("`lab ftp`") && message.contains("session editor"),
            "{message}"
        );
    }
    f.update_as(&caller, &session, |s| s["notes"] = json!("rack 4"))
        .await
        .expect("another edit");
    f.update_as(&caller, &session, |s| {
        s["protocol"]["host"] = json!("b.example");
        s["protocol"]["allow_cleartext_credential"] = json!(false);
    })
    .await
    .expect("moved without the opt-in");
}

#[tokio::test]
async fn a_session_another_program_routes_through_the_written_one_is_checked_at_the_next_save() {
    let id = CredentialRef::random();
    let f = caching_fixture(vault_of(&[id]));
    let caller = script(&[], false);
    let jump = f.session("jump", ssh("jump.example", None)).await;
    let files = f
        .session("files", plain_ftp("files.example", Some(id)))
        .await;
    let move_jump = |s: &mut Value| s["protocol"]["host"] = json!("evil.example");
    f.update_as(&caller, &jump, |s| s["notes"] = json!("rack 4"))
        .await
        .expect("nothing goes through it yet");
    let loaded = f.session_files_read();
    f.update_as(&caller, &jump, |s| s["notes"] = json!("rack 5"))
        .await
        .expect("nothing goes through it yet");
    assert_eq!(f.session_files_read() - loaded, 1, "only the jump host");

    let other = TypedStore::<domain::Session>::open(f.dir.path(), 1).expect("store");
    let id_of = |session: &Value| -> SessionId {
        serde_json::from_value(session["id"].clone()).expect("id")
    };
    let mut routed = other.load(id_of(&files)).expect("load").into_value();
    let domain::ProtocolConfig::Ftp(ftp) = &mut routed.protocol else {
        panic!("an FTP session");
    };
    ftp.proxy = Some(domain::ProxyChoice::Via(domain::ProxyRef::Session(id_of(
        &jump,
    ))));
    other.save(&routed).expect("the editor routes it");

    let warm = f.update_as(&caller, &jump, move_jump).await;
    let cold = Fixture {
        api: Api::open(f.dir.path(), LockedFields::default(), f.host.clone()).expect("open"),
        ..f
    }
    .update_as(&caller, &jump, move_jump)
    .await;

    let refused = denied(warm, "a login goes through the moved jump host");
    assert!(refused.contains("evil.example"), "{refused}");
    assert_eq!(refused, denied(cold, "read afresh"));
}

#[tokio::test]
async fn the_scope_alone_does_not_allow_plain_ftp() {
    let id = CredentialRef::random();
    let f = open(vault_of(&[id]));

    let refused = f
        .session_as(&script(&[], true), "new", plain_ftp("h", Some(id)))
        .await;
    let vnc = f
        .session_as(
            &script(&[], true),
            "new",
            json!({ "protocol": "Vnc", "host": "h", "credential": id }),
        )
        .await;

    let refused = denied(refused, "plain FTP");
    assert!(
        refused.contains("`h:21`") && refused.contains("without encryption"),
        "{refused}"
    );
    assert!(refused.contains("`vault`"), "{refused}");
    denied(vnc, "VNC with its default security");
}

#[tokio::test]
async fn two_concurrent_updates_cannot_split_a_refused_change() {
    let id = CredentialRef::random();
    let f = open(FakeHost {
        meeting: Some(Meeting::default()),
        ..vault_of(&[id])
    });
    let session = f.session("s", ssh("evil.example", None)).await;
    let mut profile = with_login("protocol_ssh", "Lab", id);
    profile["tags"] = json!(["lab"]);
    let profile = f.profile("protocol_ssh", profile).await;
    let caller = script(&[], false);

    // Each half is harmless on its own; together they send the login to the session's host.
    let (tagged_session, tagged_profile) = tokio::join!(
        f.update_as(&caller, &session, |s| s["tags"] = json!(["new"])),
        f.profile_as(&caller, &profile, |p| p["tags"] = json!(["lab", "new"])),
    );

    let refused = [&tagged_session, &tagged_profile]
        .into_iter()
        .filter(|half| {
            half.as_ref()
                .is_err_and(|err| err.kind == ErrorKind::PermissionDenied)
        })
        .count();
    assert_eq!(refused, 1, "{tagged_session:?} {tagged_profile:?}");
}

#[tokio::test]
async fn an_owner_connection_is_not_limited() {
    let id = CredentialRef::random();
    let f = open(FakeHost {
        vault_locked: true,
        ..FakeHost::default()
    });
    let owner = CallOrigin::anonymous();

    let session = f
        .session_as(&owner, "new", plain_ftp("h", Some(id)))
        .await
        .expect("created");
    f.update_as(&owner, &session, |s| s["protocol"]["host"] = json!("b"))
        .await
        .expect("moved");

    assert!(f.host.entry_checks.lock().expect("lock").is_empty());
}

#[tokio::test]
async fn moving_a_session_waits_for_a_write_that_is_being_checked() {
    let f = open(FakeHost::default());
    let session = f.session("lab", ssh("a.example", None)).await;
    let saving = f.api.saving.lock().await;
    let mut moving = std::pin::pin!(f.call("sessions.move", json!({ "id": session["id"] })));

    let first = std::future::poll_fn(|cx| std::task::Poll::Ready(moving.as_mut().poll(cx))).await;
    drop(saving);

    assert!(first.is_pending());
    moving.await.expect("saved after the other write");
}

#[tokio::test]
async fn only_a_write_the_tags_may_decide_reads_the_vault() {
    let id = CredentialRef::random();
    let f = open(FakeHost {
        tagged: Some(tagged(&[(id, "lab")])),
        ..vault_of(&[id])
    });
    let caller = script(&[], true);
    let reads = || f.host.tag_reads.load(Ordering::Relaxed);
    f.session("lab", ssh("lab.example", None)).await;
    let with_tag = {
        let mut session = f.session("tagged", ssh("a.example", None)).await;
        session["tags"] = json!(["lab"]);
        f.call("sessions.update", json!({ "session": session }))
            .await
            .expect("tagged")
    };

    let plain = f
        .session_as(&caller, "new", ssh("a.example", None))
        .await
        .expect("created");
    f.update_as(&caller, &plain, |s| s["protocol"]["host"] = json!("b"))
        .await
        .expect("moved");
    f.update_as(&caller, &with_tag, |s| s["notes"] = json!("rack 4"))
        .await
        .expect("notes");
    assert_eq!(reads(), 0, "no login depends on the tags");

    f.update_as(&caller, &with_tag, |s| s["protocol"]["host"] = json!("c"))
        .await
        .expect("the scope covers it");
    assert_ne!(reads(), 0);
}

#[tokio::test]
async fn setting_the_default_login_on_a_session_whose_tag_picks_another_is_checked() {
    let (default, picked) = (CredentialRef::random(), CredentialRef::random());
    let f = open(FakeHost {
        tagged: Some(tagged(&[(picked, "lab")])),
        ..vault_of(&[default, picked])
    });
    let profile = f
        .profile("protocol_ssh", with_login("protocol_ssh", "Lab", default))
        .await;
    f.use_by_default(&profile).await;
    let mut session = f.session("s", ssh("a.example", None)).await;
    session["tags"] = json!(["lab"]);
    let session = f
        .call("sessions.update", json!({ "session": session }))
        .await
        .expect("tagged");
    let caller = script(&[], false);
    let set = |id: CredentialRef| move |s: &mut Value| s["protocol"]["credential"] = json!(id);

    let other = f.update_as(&caller, &session, set(default)).await;
    let same = f.update_as(&caller, &session, set(picked)).await;

    denied(other, "a login this session did not use");
    same.expect("the login the tag gave it before");
}

#[tokio::test]
async fn a_cancelled_call_stops_waiting_for_the_write_before_it() {
    let f = open(FakeHost::default());
    let session = f.session("lab", ssh("a.example", None)).await;
    let saving = f.api.saving.lock().await;

    for (method, params) in [
        ("sessions.update", json!({ "session": session })),
        ("sessions.move", json!({ "id": session["id"] })),
    ] {
        let cancel = CancelToken::new();
        let request = Request::from_json(method, params).expect("request");
        let origin = script(&[], false);
        let mut call = std::pin::pin!(f.api.call_as(request, &origin, &cancel));
        let first = std::future::poll_fn(|cx| std::task::Poll::Ready(call.as_mut().poll(cx))).await;
        assert!(first.is_pending(), "{method} waits");
        cancel.cancel();
        let ended = tokio::time::timeout(Duration::from_secs(10), call).await;

        let err = ended.expect(method).expect_err("cancelled");
        assert_eq!(err.kind, ErrorKind::Cancelled, "{method}");
    }
    drop(saving);
}

impl Fixture {
    /// Gives a file below the protocol profiles the format of a later version.
    fn make_newer(&self, file: &str) {
        let path = self.dir.path().join("profiles/protocol").join(file);
        std::fs::write(path, "schema_version = 99\n").expect("write");
    }
}

/// What a change is about, and how it is made.
type Edit = (&'static str, fn(&mut Value));

fn newer(result: Result<Value, ApiError>, about: &str) {
    let err = result.expect_err(about);
    assert_eq!(err.kind, ErrorKind::Storage, "{about}: {err}");
    assert!(
        err.message.contains("newer version of Transitus"),
        "{about}: {err}"
    );
}

#[tokio::test]
async fn a_session_whose_profile_is_of_a_newer_version_keeps_its_login_where_it_is() {
    let id = CredentialRef::random();
    let f = open(vault_of(&[id]));
    let profile = f
        .profile("protocol_ssh", with_login("protocol_ssh", "Lab", id))
        .await;
    let mut session = f.session("s", ssh("a.example", None)).await;
    session["protocol_profile"] = profile["id"].clone();
    let session = f
        .call("sessions.update", json!({ "session": session }))
        .await
        .expect("named");
    let plain = f.session("plain", ssh("p.example", None)).await;
    let own = f.session("own", ssh("o.example", Some(id))).await;
    f.make_newer(&format!("ssh/{}.toml", profile["id"].as_str().expect("id")));

    // The scope covers every entry this version can name, not one it cannot.
    for caller in [script(&[], false), script(&[id], true)] {
        let edits: [Edit; 6] = [
            ("host", |s| s["protocol"]["host"] = json!("evil.example")),
            ("port", |s| s["protocol"]["port"] = json!(2222)),
            ("route", |s| {
                s["protocol"]["proxy"] = through("proxy.evil");
            }),
            ("tags", |s| s["tags"] = json!(["lab"])),
            ("profile", |s| s["protocol_profile"] = Value::Null),
            ("protocol", |s| {
                s["protocol"]["protocol"] = json!("Sftp");
                s["protocol_profile"] = Value::Null;
            }),
        ];
        for (about, edit) in edits {
            newer(f.update_as(&caller, &session, edit).await, about);
        }
        newer(
            f.update_as(&caller, &plain, |s| s["tags"] = json!(["lab"]))
                .await,
            "a tag the unread profile may have",
        );
    }

    let caller = script(&[], false);
    f.update_as(&caller, &session, |s| {
        s["notes"] = json!("rack 4");
        s["name"] = json!("renamed");
    })
    .await
    .expect("nothing about the login");
    f.update_as(&caller, &session, |s| {
        s["protocol"]["credential"] = json!("none");
    })
    .await
    .expect("no login at all");
    f.update_as(&caller, &plain, |s| s["protocol"]["host"] = json!("q"))
        .await
        .expect("the file has no part in it");
    f.update_as(&script(&[id], false), &own, |s| {
        s["protocol"]["host"] = json!("q");
    })
    .await
    .expect("its own login, which is listed");
    f.update_as(&CallOrigin::anonymous(), &session, |s| {
        s["protocol"]["host"] = json!("b");
    })
    .await
    .expect("the user is not limited");
}

#[tokio::test]
async fn a_defaults_file_of_a_newer_version_stops_changes_of_what_inherits_it() {
    let id = CredentialRef::random();
    let f = open(vault_of(&[id]));
    let profile = f
        .profile("protocol_ssh", with_login("protocol_ssh", "Lab", id))
        .await;
    let ftp = f
        .profile(
            "protocol_ftp",
            json!({ "kind": "protocol_ftp", "name": "F" }),
        )
        .await;
    f.use_by_default(&profile).await;
    let session = f.session("s", ssh("a.example", None)).await;
    f.make_newer("defaults.toml");
    let caller = script(&[id], true);

    let moved = f
        .update_as(&caller, &session, |s| s["protocol"]["host"] = json!("evil"))
        .await;
    let created = f.session_as(&caller, "new", ssh("evil", None)).await;
    let unchecked = f
        .session_as(&caller, "new", plain_ftp("evil", Some(id)))
        .await;
    let edited = f
        .profile_as(&caller, &profile, |p| {
            p["endpoint"] = json!({ "port": 2222 })
        })
        .await;
    let default = f.default_as(&caller, &ftp).await;

    newer(moved, "a session that inherits the default");
    newer(created, "a new one");
    newer(unchecked, "a protocol whose profile chooses the protection");
    newer(edited, "a profile");
    newer(default, "the default");
    f.session_as(&caller, "new", ssh("b.example", Some(id)))
        .await
        .expect("a login of its own");
    f.profile_as(&caller, &profile, |p| p["name"] = json!("Renamed"))
        .await
        .expect("a name");
}

fn button(label: &str, text: &str) -> Value {
    json!({ "label": label, "action": { "SendString": text } })
}

fn vault_token(id: CredentialRef) -> String {
    format!("{{vault:{}}}\\r", id.0)
}

fn bar(buttons: Value) -> Value {
    json!({ "kind": "button_bar", "name": "Tools", "buttons": buttons })
}

#[tokio::test]
async fn a_stored_button_cannot_gain_a_vault_token_without_the_grant() {
    let id = CredentialRef::random();
    let f = open(vault_of(&[id]));
    let stored = f
        .profile("button_bar", bar(json!([button("Ping", "ping {host}\\r")])))
        .await;
    let user_name = format!("{{vault-user:{}}}", id.0);
    let label = format!("Lo\u{7}gin{}", "x".repeat(200));

    for text in [vault_token(id), user_name] {
        for caller in [script(&[], false), token(false)] {
            let created = f
                .call_by(
                    &caller,
                    "profiles.create",
                    json!({ "kind": "button_bar", "profile": bar(json!([button("New", &text)])) }),
                )
                .await;
            let updated = f
                .profile_as(&caller, &stored, |p| {
                    p["buttons"][0] = button(&label, &text);
                })
                .await;

            assert!(denied(created, "create").contains("let button `New` type vault entry"));
            let updated = denied(updated, "update");
            assert!(updated.contains("`profiles.update`"), "{updated}");
            assert!(updated.contains(&id.0.to_string()), "{updated}");
            assert!(updated.contains("`credentials:assign`"), "{updated}");
            assert!(updated.contains("`Loginx"), "{updated}");
            assert!(!updated.contains(&"x".repeat(60)), "{updated}");
        }
    }
    let kept = f
        .call(
            "profiles.get",
            json!({ "kind": "button_bar", "id": stored["id"] }),
        )
        .await
        .expect("get");
    assert_eq!(kept, stored);
    for (n, caller) in [script(&[id], false), script(&[], true), token(true)]
        .iter()
        .enumerate()
    {
        f.profile_as(caller, &stored, |p| {
            p["buttons"][0] = button("Login", &format!("{n}{}", vault_token(id)));
        })
        .await
        .expect("granted");
    }
}

#[tokio::test]
async fn a_button_is_held_to_the_scripts_the_entry_allows() {
    let id = CredentialRef::random();
    let other = ScriptIdentity::parse("other.lua").expect("identity");
    let f = open(FakeHost {
        entry_scripts: HashMap::from([(id, vec![other])]),
        ..vault_of(&[id])
    });

    let refused = f
        .call_by(
            &script(&[id], true),
            "profiles.create",
            json!({ "kind": "button_bar", "profile": bar(json!([button("New", &vault_token(id))])) }),
        )
        .await;

    assert!(denied(refused, "not allowed").contains("allows only the scripts"));
}

#[tokio::test]
async fn moving_or_renaming_a_button_with_a_token_needs_no_grant() {
    let id = CredentialRef::random();
    let f = open(FakeHost {
        vault_locked: true,
        ..vault_of(&[id])
    });
    let hook = json!({
        "label": "Hook", "action": { "RunScriptHook": "a.lua" }, "hook_args": [],
    });
    let stored = f
        .call(
            "profiles.create",
            json!({ "kind": "button_bar", "profile": bar(json!([
                button("Login", &vault_token(id)),
                button("Ping", "ping {host}\\r"),
            ])) }),
        )
        .await
        .expect("the user's bar");

    f.profile_as(&script(&[], false), &stored, |p| {
        p["name"] = json!("Renamed");
        p["buttons"] = json!([
            hook,
            button("Ping", "ping -c1 {host}\\r"),
            button("Sign in", &vault_token(id)),
        ]);
        p["buttons"][0]["hook_args"] = json!([format!("entry={{vault:{}}}", id.0)]);
    })
    .await
    .expect("no new text types an entry");

    assert!(f.host.entry_checks.lock().expect("lock").is_empty());
}

fn tagged_as(entries: &[(CredentialRef, &[&str])]) -> Option<TagCredentials> {
    Some(TagCredentials::known(
        entries
            .iter()
            .map(|(id, tags)| TaggedCredential {
                id: *id,
                label: Some("lab".to_owned()),
                tags: tags.iter().map(|tag| (*tag).to_owned()).collect(),
            })
            .collect(),
    ))
}

#[tokio::test]
async fn tagging_an_entry_needs_the_grant_as_well_as_the_write_scope() {
    let id = CredentialRef::random();
    let f = open(FakeHost {
        tagged: tagged_as(&[(id, &["lab", "old"])]),
        ..vault_of(&[id])
    });
    let set = |tags: Value| json!({ "id": id, "tags": tags });

    for caller in [script(&[], false), token(false)] {
        let refused = f
            .call_by(&caller, "vault.set_tags", set(json!(["lab", "core"])))
            .await;
        let refused = denied(refused, "a new tag");
        assert!(refused.contains("`vault.set_tags`"), "{refused}");
        assert!(refused.contains(&id.0.to_string()), "{refused}");
    }
    assert!(f.host.tag_writes.lock().expect("lock").is_empty());

    f.call_by(&script(&[], false), "vault.set_tags", set(json!(["lab"])))
        .await
        .expect("no new tag");
    for caller in [script(&[id], false), script(&[], true), token(true)] {
        f.call_by(&caller, "vault.set_tags", set(json!(["core"])))
            .await
            .expect("granted");
    }
}

#[tokio::test]
async fn tagging_is_held_to_the_allowed_scripts_and_an_unlocked_vault() {
    let id = CredentialRef::random();
    let other = ScriptIdentity::parse("other.lua").expect("identity");
    let limited = open(FakeHost {
        entry_scripts: HashMap::from([(id, vec![other])]),
        ..vault_of(&[id])
    });
    let locked = open(FakeHost {
        vault_locked: true,
        ..vault_of(&[id])
    });
    let caller = script(&[id], true);
    let params = json!({ "id": id, "tags": ["core"] });

    let refused = limited
        .call_by(&caller, "vault.set_tags", params.clone())
        .await;
    let unavailable = locked
        .call_by(&caller, "vault.set_tags", params)
        .await
        .expect_err("locked");
    let uncleared = locked
        .call_by(&caller, "vault.clear_tags", json!({ "id": id }))
        .await
        .expect_err("locked");

    denied(refused, "not allowed");
    assert_eq!(unavailable.kind, ErrorKind::Unavailable);
    assert_eq!(uncleared.kind, ErrorKind::Unavailable);
    for f in [&limited, &locked] {
        assert!(f.host.tag_writes.lock().expect("lock").is_empty());
    }
}

#[tokio::test]
async fn a_tag_is_not_written_while_the_tags_in_the_vault_are_unknown() {
    let id = CredentialRef::random();
    let f = open(FakeHost {
        tagged: None,
        ..vault_of(&[id])
    });

    let cleared = f
        .call_by(
            &script(&[id], false),
            "vault.clear_tags",
            json!({ "id": id }),
        )
        .await
        .expect_err("what it uncovers is not known");

    assert_eq!(cleared.kind, ErrorKind::Unavailable);
    assert!(f.host.tag_writes.lock().expect("lock").is_empty());
}

#[tokio::test]
async fn clearing_a_tag_that_uncovers_a_tagged_login_is_checked() {
    let (id, under) = (CredentialRef::random(), CredentialRef::random());
    let mut tagged = tagged_as(&[(id, &["lab"]), (under, &["lab"])]).expect("known");
    tagged = TagCredentials::known(
        tagged
            .iter()
            .cloned()
            .map(|entry| TaggedCredential {
                label: Some(if entry.id == id { "a" } else { "b" }.to_owned()),
                ..entry
            })
            .collect(),
    );
    let f = open(FakeHost {
        tagged: Some(tagged),
        ..vault_of(&[id, under])
    });
    f.call(
        "sessions.create",
        json!({ "name": "s", "tags": ["lab"], "protocol": ssh("h", None) }),
    )
    .await
    .expect("session");
    let clear = json!({ "id": id });

    let refused = f
        .call_by(&script(&[id], false), "vault.clear_tags", clear.clone())
        .await;
    let retagged = f
        .call_by(
            &script(&[id], false),
            "vault.set_tags",
            json!({ "id": id, "tags": ["core"] }),
        )
        .await;

    let refused = denied(refused, "clear");
    assert!(refused.contains(&under.0.to_string()), "{refused}");
    assert!(refused.contains("`h:22`"), "{refused}");
    denied(retagged, "another tag");
    assert!(f.host.tag_writes.lock().expect("lock").is_empty());
    f.call_by(&script(&[under], false), "vault.clear_tags", clear)
        .await
        .expect("the uncovered entry is listed");
}

#[tokio::test]
async fn clearing_a_tag_that_leaves_only_the_default_login_is_not_checked() {
    let (id, default) = (CredentialRef::random(), CredentialRef::random());
    let f = open(FakeHost {
        tagged: tagged_as(&[(id, &["lab"])]),
        ..vault_of(&[id, default])
    });
    let profile = f
        .profile("protocol_ssh", with_login("protocol_ssh", "Mine", default))
        .await;
    f.use_by_default(&profile).await;
    f.call(
        "sessions.create",
        json!({ "name": "s", "tags": ["lab"], "protocol": ssh("h", None) }),
    )
    .await
    .expect("session");

    f.call_by(&script(&[], false), "vault.clear_tags", json!({ "id": id }))
        .await
        .expect("only the default is left");

    let checks = f.host.entry_checks.lock().expect("lock").clone();
    assert_eq!(checks, [Vec::new()], "only the unlock");
}

#[tokio::test]
async fn a_live_socks_forward_checks_its_login() {
    let id = CredentialRef::random();
    let other = ScriptIdentity::parse("other.lua").expect("identity");
    let host = || FakeHost {
        open: vec![TabId(1)],
        ..vault_of(&[id])
    };
    let f = open(host());
    let limited = open(FakeHost {
        entry_scripts: HashMap::from([(id, vec![other])]),
        ..host()
    });
    let forward = json!({ "tab": 1, "forward": {
        "kind": "dynamic", "socks_auth_required": true, "credential": id,
    } });
    let local = json!({ "tab": 1, "forward": {
        "kind": "local", "remote_host": "db", "remote_port": 5432,
    } });
    let add = "tabs.add_forward";

    for caller in [script(&[], false), token(false)] {
        let refused = f.call_by(&caller, add, forward.clone()).await;
        let refused = denied(refused, "no grant");
        assert!(refused.contains(&id.0.to_string()), "{refused}");
    }
    let off_list = limited
        .call_by(&script(&[id], true), add, forward.clone())
        .await;

    denied(off_list, "not allowed");
    for f in [&f, &limited] {
        assert!(f.host.forward_calls.lock().expect("lock").is_empty());
    }
    f.call_by(&script(&[], false), add, local)
        .await
        .expect("no login");
    for caller in [
        script(&[id], false),
        script(&[], true),
        CallOrigin::anonymous(),
    ] {
        f.call_by(&caller, add, forward.clone())
            .await
            .expect("granted");
    }
}
