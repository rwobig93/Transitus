use std::path::Path;

use serde_json::{Value, json};
use transitus_core::model::{
    CleartextOverrides, ProfileProtocol, ProtocolConfig, ProtocolProfileId, Session as Stored,
    SshProtocolProfile, TelnetProtocolProfile,
};
use transitus_core::profiles::{ProfileStore, Profiles};
use transitus_core::storage::TypedStore;

use super::*;

const KINDS: [&str; 9] = [
    "protocol_ssh",
    "protocol_sftp",
    "protocol_scp",
    "protocol_telnet",
    "protocol_serial",
    "protocol_rdp",
    "protocol_vnc",
    "protocol_ftp",
    "protocol_local_shell",
];

fn protocol_of(kind: &str) -> ProfileProtocol {
    ProfileProtocol::ALL
        .into_iter()
        .find(|protocol| crate::api::ProfileKind::of_protocol(*protocol).as_str() == kind)
        .expect("a protocol kind")
}

fn builtin_name(kind: &str) -> String {
    protocol_of(kind).builtin_name()
}

/// The one setting [`profile`] sets, as unit, field and value: the user name, or the cursor blink
/// of a local shell, which has no login.
fn setting_of(kind: &str) -> (&'static str, &'static str, Value) {
    if kind == "protocol_local_shell" {
        ("terminal", "cursor_blink", json!(true))
    } else {
        ("login", "username", json!("ops"))
    }
}

/// A profile of `kind` as a caller sends it, setting only [`setting_of`] the kind.
fn profile(kind: &str, name: &str) -> Value {
    let (unit, field, value) = setting_of(kind);
    json!({ "kind": kind, "name": name, unit: { field: value } })
}

fn agent_locked() -> LockedFields {
    LockedFields {
        ssh_agent_forwarding: true,
        ..LockedFields::default()
    }
}

fn agent_on(name: &str) -> Value {
    json!({ "kind": "protocol_ssh", "name": name, "ssh_extras": { "agent_forwarding": true } })
}

fn telnet_protocol() -> Value {
    json!({ "protocol": "Telnet", "host": "10.0.0.2", "port": 23 })
}

impl Fixture {
    async fn make(&self, kind: &str, profile: Value) -> Result<Value, ApiError> {
        self.call(
            "profiles.create",
            json!({ "kind": kind, "profile": profile }),
        )
        .await
    }

    async fn listed(&self, kind: &str) -> Vec<String> {
        let listed = self
            .call("profiles.list", json!({ "kind": kind }))
            .await
            .expect("list");
        listed
            .as_array()
            .expect("array")
            .iter()
            .map(|entry| entry["name"].as_str().expect("name").to_owned())
            .collect()
    }

    async fn default_of(&self, kind: &str) -> Value {
        self.call("profiles.get_default", json!({ "kind": kind }))
            .await
            .expect("get_default")
    }

    async fn set_default(&self, kind: &str, id: &Value) -> Result<Value, ApiError> {
        self.call("profiles.set_default", json!({ "kind": kind, "id": id }))
            .await
    }

    async fn session_with(&self, name: &str, protocol: Value, profile: Value) -> Value {
        self.call(
            "sessions.create",
            json!({ "name": name, "protocol": protocol, "protocol_profile": profile }),
        )
        .await
        .expect("session")
    }

    async fn effective(&self, session: &Value) -> Value {
        self.call("sessions.get_effective", json!({ "id": session["id"] }))
            .await
            .expect("get_effective")
    }

    fn stored_session(&self, session: &Value) -> Stored {
        let id: SessionId = serde_json::from_value(session["id"].clone()).expect("id");
        TypedStore::<Stored>::open(self.dir.path(), 1)
            .expect("store")
            .load(id)
            .expect("load")
            .into_value()
    }
}

fn save_ssh(dir: &Path, profile: &SshProtocolProfile) {
    ProfileStore::<SshProtocolProfile>::open(dir)
        .expect("open the store")
        .save(profile)
        .expect("save the profile");
}

#[tokio::test]
async fn every_protocol_kind_is_created_read_updated_listed_and_deleted() {
    let f = fixture();

    for kind in KINDS {
        let created = f.make(kind, profile(kind, "Lab")).await.expect(kind);
        let id = created["id"].clone();
        let (unit, field, value) = setting_of(kind);
        assert_eq!(created["kind"], kind);
        assert_eq!(created[unit][field], value, "{kind}");

        let read = f
            .call("profiles.get", json!({ "kind": kind, "id": id }))
            .await
            .expect("get");
        let mut renamed = read.clone();
        renamed["name"] = json!("Lab 2");
        let updated = f
            .call(
                "profiles.update",
                json!({ "kind": kind, "id": id, "profile": renamed }),
            )
            .await
            .expect("update");
        let listed = f
            .call("profiles.list", json!({ "kind": kind }))
            .await
            .expect("list");

        assert_eq!(read, created, "{kind}");
        assert_eq!(updated["name"], "Lab 2", "{kind}");
        let names: Vec<&str> = listed
            .as_array()
            .expect("array")
            .iter()
            .map(|entry| entry["name"].as_str().expect("name"))
            .collect();
        assert!(names.contains(&"Lab 2"), "{kind}: {names:?}");
        assert!(names.contains(&builtin_name(kind).as_str()), "{kind}");
        let deleted = f
            .call("profiles.delete", json!({ "kind": kind, "id": id }))
            .await
            .expect("delete");
        assert_eq!(deleted, json!({ "reassigned": 0 }), "{kind}");
        let gone = f
            .call("profiles.get", json!({ "kind": kind, "id": id }))
            .await
            .expect_err("gone");
        assert_eq!(gone.kind, ErrorKind::NotFound, "{kind}");
    }
}

#[tokio::test]
async fn a_profile_of_another_kind_than_the_call_names_is_refused() {
    let f = fixture();

    let err = f
        .make("protocol_ssh", profile("protocol_telnet", "Lab"))
        .await
        .expect_err("mismatch");

    assert_eq!(err.kind, ErrorKind::InvalidRequest);
    assert!(err.message.contains("protocol_telnet"), "{err}");
    assert!(
        f.listed("protocol_ssh").await.len() == 1,
        "only the built-in"
    );
}

#[tokio::test]
async fn the_default_of_one_protocol_does_not_change_another() {
    let f = fixture();
    let ssh = f
        .make("protocol_ssh", profile("protocol_ssh", "Ssh"))
        .await
        .expect("ssh");
    let telnet = f
        .make("protocol_telnet", profile("protocol_telnet", "Telnet"))
        .await
        .expect("telnet");
    for kind in KINDS {
        assert_eq!(f.default_of(kind).await, Value::Null, "{kind}");
    }

    f.set_default("protocol_ssh", &ssh["id"])
        .await
        .expect("set");

    assert_eq!(
        f.default_of("protocol_ssh").await,
        json!({ "id": ssh["id"], "name": "Ssh" })
    );
    for kind in KINDS.into_iter().filter(|kind| *kind != "protocol_ssh") {
        assert_eq!(f.default_of(kind).await, Value::Null, "{kind}");
    }
    f.set_default("protocol_telnet", &telnet["id"])
        .await
        .expect("set telnet");
    f.call("profiles.set_default", json!({ "kind": "protocol_ssh" }))
        .await
        .expect("clear");
    assert_eq!(f.default_of("protocol_ssh").await, Value::Null);
    assert_eq!(
        f.default_of("protocol_telnet").await,
        json!({ "id": telnet["id"], "name": "Telnet" })
    );
    let builtin = ProfileProtocol::Ssh.builtin_id().0.to_string();
    f.set_default("protocol_ssh", &json!(builtin))
        .await
        .expect("the built-in profile may be the default");
}

#[tokio::test]
async fn a_built_in_profile_lists_and_reads_but_refuses_update_and_delete() {
    let f = fixture();
    let id = json!(ProfileProtocol::Rdp.builtin_id().0.to_string());

    let read = f
        .call("profiles.get", json!({ "kind": "protocol_rdp", "id": id }))
        .await
        .expect("get");
    let mut changed = read.clone();
    changed["name"] = json!("Mine");
    let update = f
        .call(
            "profiles.update",
            json!({ "kind": "protocol_rdp", "id": id, "profile": changed }),
        )
        .await
        .expect_err("read-only");
    let delete = f
        .call(
            "profiles.delete",
            json!({ "kind": "protocol_rdp", "id": id }),
        )
        .await
        .expect_err("read-only");
    let delete_with_default = f
        .call(
            "profiles.delete",
            json!({ "kind": "protocol_rdp", "id": id, "use_default": true }),
        )
        .await
        .expect_err("read-only");

    assert_eq!(read["name"], builtin_name("protocol_rdp"));
    for err in [update, delete, delete_with_default] {
        assert_eq!(err.kind, ErrorKind::InvalidRequest);
        assert!(err.message.contains("read-only"), "{err}");
    }
    assert_eq!(
        f.listed("protocol_rdp").await,
        [builtin_name("protocol_rdp")],
        "nothing was stored"
    );
}

#[tokio::test]
async fn every_built_in_protocol_profile_refuses_writes_and_create_never_reuses_its_id() {
    let f = fixture();
    for kind in KINDS {
        let builtin = protocol_of(kind).builtin_id().0.to_string();
        let read = f
            .call("profiles.get", json!({ "kind": kind, "id": builtin }))
            .await
            .expect("get");
        let mut changed = read.clone();
        changed["name"] = json!("Mine");
        let update = f
            .call(
                "profiles.update",
                json!({ "kind": kind, "id": builtin, "profile": changed }),
            )
            .await
            .expect_err("read-only");
        let delete = f
            .call("profiles.delete", json!({ "kind": kind, "id": builtin }))
            .await
            .expect_err("read-only");
        for err in [update, delete] {
            assert_eq!(err.kind, ErrorKind::InvalidRequest, "{kind}");
            assert!(err.message.contains("read-only"), "{kind}: {err}");
        }

        let mut sent = profile(kind, "Copy");
        sent["id"] = json!(builtin);
        let created = f.make(kind, sent).await.expect("create");
        assert_ne!(created["id"], json!(builtin), "{kind}");
        assert_eq!(
            f.listed(kind).await.len(),
            2,
            "{kind}: the built-in and the new profile"
        );
    }
}

#[tokio::test]
async fn deleting_a_protocol_profile_sessions_use_reassigns_them() {
    let f = fixture();
    let doomed = f
        .make("protocol_ssh", profile("protocol_ssh", "Doomed"))
        .await
        .expect("doomed");
    let heir = f
        .make("protocol_ssh", profile("protocol_ssh", "Heir"))
        .await
        .expect("heir");
    let a = f
        .session_with("a", ssh_protocol(), doomed["id"].clone())
        .await;
    let b = f
        .session_with("b", ssh_protocol(), doomed["id"].clone())
        .await;
    let delete = |extra: Value| {
        let mut params = json!({ "kind": "protocol_ssh", "id": doomed["id"] });
        params
            .as_object_mut()
            .expect("object")
            .extend(extra.as_object().expect("object").clone());
        f.call("profiles.delete", params)
    };

    let refused = delete(json!({})).await.expect_err("in use");
    let done = delete(json!({ "replacement": heir["id"] }))
        .await
        .expect("delete");

    assert_eq!(refused.kind, ErrorKind::InvalidRequest);
    assert!(refused.message.contains("a, b"), "{refused}");
    assert_eq!(done, json!({ "reassigned": 2 }));
    let heir_id = heir["id"].as_str().expect("id").parse().expect("uuid");
    assert_eq!(
        f.stored_session(&a).protocol_profile,
        Some(ProtocolProfileId(heir_id))
    );
    let again = f
        .call(
            "profiles.delete",
            json!({ "kind": "protocol_ssh", "id": heir["id"], "use_default": true }),
        )
        .await
        .expect("use_default");
    assert_eq!(again, json!({ "reassigned": 2 }));
    assert_eq!(f.stored_session(&b).protocol_profile, None);
}

#[tokio::test]
async fn a_session_names_a_protocol_profile_of_its_own_protocol_only() {
    let f = fixture();
    let ssh = f
        .make("protocol_ssh", profile("protocol_ssh", "Ssh"))
        .await
        .expect("ssh");
    let telnet = f
        .make("protocol_telnet", profile("protocol_telnet", "Telnet"))
        .await
        .expect("telnet");
    let unknown = json!(uuid::Uuid::new_v4().to_string());
    let create = |profile: &Value| {
        f.call(
            "sessions.create",
            json!({ "name": "s", "protocol": ssh_protocol(), "protocol_profile": profile }),
        )
    };

    let mismatch = create(&telnet["id"]).await.expect_err("telnet profile");
    let missing = create(&unknown).await.expect_err("no such profile");
    let session = create(&ssh["id"]).await.expect("ssh profile");

    assert_eq!(mismatch.kind, ErrorKind::InvalidRequest);
    assert!(
        mismatch.message.contains("Telnet profile") && mismatch.message.contains("SSH session"),
        "{mismatch}"
    );
    assert_eq!(missing.kind, ErrorKind::InvalidRequest);
    assert_eq!(session["protocol_profile"], ssh["id"]);
    assert_eq!(
        f.call("sessions.get", json!({ "id": session["id"] }))
            .await
            .expect("get")["protocol_profile"],
        ssh["id"]
    );
    let mut moved = session.clone();
    moved["protocol_profile"] = telnet["id"].clone();
    let refused = f
        .call("sessions.update", json!({ "session": moved }))
        .await
        .expect_err("mismatch");
    assert_eq!(refused.kind, ErrorKind::InvalidRequest);
    assert_eq!(
        f.stored_session(&session)
            .protocol_profile
            .map(|p| p.0.to_string()),
        ssh["id"].as_str().map(str::to_owned)
    );
    let mut protocol_changed = session.clone();
    protocol_changed["protocol"] = telnet_protocol();
    let refused = f
        .call("sessions.update", json!({ "session": protocol_changed }))
        .await
        .expect_err("the protocol no longer fits the profile");
    assert_eq!(refused.kind, ErrorKind::InvalidRequest);
    let mut cleared = session.clone();
    cleared["protocol_profile"] = Value::Null;
    let updated = f
        .call("sessions.update", json!({ "session": cleared }))
        .await
        .expect("clearing the profile");
    assert_eq!(updated["protocol_profile"], Value::Null);
    assert_eq!(f.stored_session(&session).protocol_profile, None);
}

#[tokio::test]
async fn a_session_that_names_a_vanished_profile_can_still_be_edited() {
    let f = fixture();
    let session = f
        .call(
            "sessions.create",
            json!({ "name": "s", "protocol": ssh_protocol() }),
        )
        .await
        .expect("create");
    let mut stored = f.stored_session(&session);
    stored.protocol_profile = Some(ProtocolProfileId(uuid::Uuid::new_v4()));
    TypedStore::<Stored>::open(f.dir.path(), 1)
        .expect("store")
        .save(&stored)
        .expect("save");
    let mut renamed = session.clone();
    renamed["name"] = json!("renamed");
    renamed["protocol_profile"] = json!(stored.protocol_profile.map(|id| id.0.to_string()));

    f.call("sessions.update", json!({ "session": renamed }))
        .await
        .expect("an edit that leaves the profile alone");
}

#[tokio::test]
async fn a_locked_unit_is_refused_on_a_profile_write_a_default_and_a_session_switch() {
    let f = fixture_with(agent_locked(), FakeHost::default());
    let plain = f
        .make("protocol_ssh", profile("protocol_ssh", "Plain"))
        .await
        .expect("a profile that sets nothing locked");
    let off = f
        .make(
            "protocol_ssh",
            json!({ "kind": "protocol_ssh", "name": "Off", "ssh_extras": { "agent_forwarding": false } }),
        )
        .await
        .expect("turning it off is allowed");
    let mut locked_on = SshProtocolProfile::empty("Agent".into());
    locked_on.ssh_extras.agent_forwarding = Some(true);
    save_ssh(f.dir.path(), &locked_on);

    let created = f
        .make("protocol_ssh", agent_on("New"))
        .await
        .expect_err("locked");
    let mut turned_on = plain.clone();
    turned_on["ssh_extras"] = json!({ "agent_forwarding": true });
    let updated = f
        .call(
            "profiles.update",
            json!({ "kind": "protocol_ssh", "id": plain["id"], "profile": turned_on }),
        )
        .await
        .expect_err("locked");
    let default = f
        .set_default("protocol_ssh", &json!(locked_on.id.0.to_string()))
        .await
        .expect_err("locked");
    let session = f
        .session_with("s", ssh_protocol(), plain["id"].clone())
        .await;
    let mut switched = session.clone();
    switched["protocol_profile"] = json!(locked_on.id.0.to_string());
    let switch = f
        .call("sessions.update", json!({ "session": switched }))
        .await
        .expect_err("locked");
    let doomed = f
        .make("protocol_ssh", profile("protocol_ssh", "Doomed"))
        .await
        .expect("doomed");
    f.session_with("u", ssh_protocol(), doomed["id"].clone())
        .await;
    let delete = f
        .call(
            "profiles.delete",
            json!({ "kind": "protocol_ssh", "id": doomed["id"], "replacement": locked_on.id.0.to_string() }),
        )
        .await
        .expect_err("locked");

    for err in [created, updated, default, switch, delete] {
        assert_eq!(err.kind, ErrorKind::PermissionDenied, "{err}");
        assert_eq!(
            err.message,
            "SSH agent forwarding is locked by the administrator policy"
        );
    }
    assert_eq!(
        f.call(
            "profiles.get",
            json!({ "kind": "protocol_ssh", "id": plain["id"] })
        )
        .await
        .expect("get")["ssh_extras"],
        Value::Null,
        "the refused update stored nothing"
    );
    assert_eq!(f.default_of("protocol_ssh").await, Value::Null);
    assert_eq!(
        f.stored_session(&session)
            .protocol_profile
            .map(|p| p.0.to_string()),
        plain["id"].as_str().map(str::to_owned)
    );
    assert!(
        f.listed("protocol_ssh")
            .await
            .contains(&"Doomed".to_owned()),
        "the refused delete removed nothing"
    );
    assert_eq!(off["ssh_extras"]["agent_forwarding"], false);
}

#[tokio::test]
async fn a_write_that_makes_a_session_connect_through_itself_is_refused_for_profiles_and_defaults()
{
    let f = fixture();
    let jump = f
        .call(
            "sessions.create",
            json!({ "name": "jump", "protocol": ssh_protocol() }),
        )
        .await
        .expect("jump");
    let via_jump = json!({ "proxy": { "kind": "Session", "value": jump["id"] } });
    let calm = f
        .make("protocol_ssh", profile("protocol_ssh", "Calm"))
        .await
        .expect("calm");
    let mut loops = calm.clone();
    loops["name"] = json!("Loops");
    loops["connect_through"] = via_jump.clone();
    let looping = f
        .make("protocol_ssh", {
            let mut fresh = loops.clone();
            fresh.as_object_mut().expect("object").remove("id");
            fresh
        })
        .await
        .expect("not the default yet, so nothing inherits it");
    f.set_default("protocol_ssh", &calm["id"])
        .await
        .expect("calm default");

    let updated = f
        .call(
            "profiles.update",
            json!({ "kind": "protocol_ssh", "id": calm["id"], "profile": {
                "kind": "protocol_ssh", "id": calm["id"], "name": "Calm", "schema_version": 1,
                "connect_through": via_jump } }),
        )
        .await
        .expect_err("loop");
    let default = f
        .set_default("protocol_ssh", &looping["id"])
        .await
        .expect_err("loop");
    let own = f
        .call(
            "sessions.update",
            json!({ "session": { "id": jump["id"], "name": "jump", "tags": [],
                "protocol": ssh_protocol(), "protocol_profile": looping["id"] } }),
        )
        .await
        .expect_err("loop");

    for err in [updated, default, own] {
        assert_eq!(err.kind, ErrorKind::InvalidRequest, "{err}");
        assert!(err.message.contains("jump -> jump"), "{err}");
    }
    assert_eq!(
        f.default_of("protocol_ssh").await["id"],
        calm["id"],
        "the default is unchanged"
    );
}

#[tokio::test]
async fn a_script_may_clear_the_cleartext_opt_in_but_not_turn_it_on() {
    let f = fixture();
    let on = |protocol: &mut Value| protocol["allow_cleartext_credential"] = json!(true);
    let mut telnet = telnet_protocol();
    on(&mut telnet);

    let created = f
        .call(
            "sessions.create",
            json!({ "name": "t", "protocol": telnet }),
        )
        .await
        .expect_err("on");
    let off = {
        let mut protocol = telnet_protocol();
        protocol["allow_cleartext_credential"] = json!(false);
        f.call(
            "sessions.create",
            json!({ "name": "off", "protocol": protocol }),
        )
        .await
        .expect("false is allowed")
    };
    let mut turned_on = off.clone();
    turned_on["protocol"]["allow_cleartext_credential"] = json!(true);
    let updated = f
        .call("sessions.update", json!({ "session": turned_on }))
        .await
        .expect_err("on");
    let plain = f
        .call(
            "sessions.create",
            json!({ "name": "plain", "protocol": telnet_protocol() }),
        )
        .await
        .expect("no override");
    let mut turned_on = plain.clone();
    turned_on["protocol"]["allow_cleartext_credential"] = json!(true);
    let from_inherited = f
        .call("sessions.update", json!({ "session": turned_on }))
        .await
        .expect_err("on");

    for err in [&created, &updated, &from_inherited] {
        assert_eq!(err.kind, ErrorKind::PermissionDenied, "{err}");
        assert!(
            err.message.contains("in the session or profile editor"),
            "{err}"
        );
    }
    assert_eq!(
        f.stored_session(&off).protocol.cleartext_overrides(),
        Some(CleartextOverrides {
            allow_cleartext_credential: Some(false)
        })
    );
    assert_eq!(
        f.stored_session(&plain).protocol.cleartext_overrides(),
        Some(CleartextOverrides {
            allow_cleartext_credential: None
        })
    );
    let names: Vec<String> = f
        .call("sessions.list", Value::Null)
        .await
        .expect("list")
        .as_array()
        .expect("array")
        .iter()
        .map(|s| s["name"].as_str().expect("name").to_owned())
        .collect();
    assert!(
        !names.contains(&"t".to_owned()),
        "nothing was stored: {names:?}"
    );
}

#[tokio::test]
async fn a_session_that_already_allows_cleartext_can_still_be_edited_and_cleared() {
    let f = fixture();
    let created = f
        .call(
            "sessions.create",
            json!({ "name": "t", "protocol": telnet_protocol() }),
        )
        .await
        .expect("create");
    let mut stored = f.stored_session(&created);
    let ProtocolConfig::Telnet(config) = &mut stored.protocol else {
        unreachable!("telnet session");
    };
    config.allow_cleartext_credential = Some(true);
    TypedStore::<Stored>::open(f.dir.path(), 1)
        .expect("store")
        .save(&stored)
        .expect("save");
    let mut renamed = f
        .call("sessions.get", json!({ "id": created["id"] }))
        .await
        .expect("get");
    renamed["name"] = json!("renamed");
    f.call("sessions.update", json!({ "session": renamed }))
        .await
        .expect("an edit that leaves the opt-in as stored");

    let mut cleared = renamed.clone();
    cleared["protocol"]
        .as_object_mut()
        .expect("object")
        .remove("allow_cleartext_credential");
    f.call("sessions.update", json!({ "session": cleared }))
        .await
        .expect("removing the override");

    assert_eq!(
        f.stored_session(&created).protocol.cleartext_overrides(),
        Some(CleartextOverrides {
            allow_cleartext_credential: None
        })
    );
}

#[tokio::test]
async fn a_profile_may_clear_the_cleartext_opt_in_but_not_turn_it_on() {
    let f = fixture();
    let on = json!({ "kind": "protocol_telnet", "name": "On", "cleartext": { "allow_cleartext_credential": true } });
    let off = json!({ "kind": "protocol_telnet", "name": "Off", "cleartext": { "allow_cleartext_credential": false } });

    let created = f.make("protocol_telnet", on).await.expect_err("on");
    let made = f
        .make("protocol_telnet", off)
        .await
        .expect("false is allowed");
    let mut turned_on = made.clone();
    turned_on["cleartext"]["allow_cleartext_credential"] = json!(true);
    let updated = f
        .call(
            "profiles.update",
            json!({ "kind": "protocol_telnet", "id": made["id"], "profile": turned_on }),
        )
        .await
        .expect_err("on");
    let mut removed = made.clone();
    removed.as_object_mut().expect("object").remove("cleartext");
    let cleared = f
        .call(
            "profiles.update",
            json!({ "kind": "protocol_telnet", "id": made["id"], "profile": removed }),
        )
        .await
        .expect("removing the override");

    for err in [&created, &updated] {
        assert_eq!(err.kind, ErrorKind::PermissionDenied, "{err}");
    }
    assert_eq!(cleared["cleartext"], Value::Null);
    let mut expected = vec!["Off".to_owned(), builtin_name("protocol_telnet")];
    expected.sort();
    let mut names = f.listed("protocol_telnet").await;
    names.sort();
    assert_eq!(names, expected);
}

#[tokio::test]
async fn get_effective_reports_each_value_with_the_layer_it_came_from() {
    let f = fixture();
    let mut default = SshProtocolProfile::empty("Team default".into());
    default.endpoint.port = Some(2200);
    default.login.user_name = Some("team".into());
    default.tab_title.tab_title = transitus_core::tab_title::TabTitle {
        mode: transitus_core::tab_title::TabTitleMode::Name,
        template: String::new(),
    };
    save_ssh(f.dir.path(), &default);
    Profiles::<SshProtocolProfile>::open(f.dir.path())
        .expect("open")
        .set_default(Some(default.id))
        .expect("default");
    let named = f
        .make(
            "protocol_ssh",
            json!({ "kind": "protocol_ssh", "name": "Ops", "login": { "username": "ops" } }),
        )
        .await
        .expect("profile");
    let own = f
        .call(
            "sessions.create",
            json!({ "name": "own", "protocol": { "protocol": "Ssh", "host": "h", "port": 2022 },
                "protocol_profile": named["id"] }),
        )
        .await
        .expect("own");
    let inheriting = f
        .call(
            "sessions.create",
            json!({ "name": "inheriting", "protocol": { "protocol": "Ssh", "host": "h" } }),
        )
        .await
        .expect("inheriting");

    let effective = f.effective(&own).await;
    let inherited = f.effective(&inheriting).await;

    assert_eq!(effective["protocol"], "ssh");
    assert_eq!(effective["host"], "h");
    assert_eq!(
        effective["parent"],
        json!({ "kind": "profile", "id": named["id"], "name": "Ops" })
    );
    assert_eq!(effective["settings"]["endpoint"]["port"], 2022);
    assert_eq!(
        effective["sources"]["endpoint.port"],
        json!({ "source": "session" })
    );
    assert_eq!(effective["settings"]["login"]["username"], "ops");
    assert_eq!(
        effective["sources"]["login.username"],
        json!({ "source": "profile", "id": named["id"], "name": "Ops" })
    );
    assert_eq!(
        effective["sources"]["tab_title.tab_title"],
        json!({ "source": "built_in" })
    );
    assert_eq!(inherited["settings"]["endpoint"]["port"], 2200);
    assert_eq!(inherited["settings"]["login"]["username"], "team");
    let team = json!({ "source": "default_profile", "id": default.id.0.to_string(), "name": "Team default" });
    assert_eq!(inherited["sources"]["endpoint.port"], team);
    assert_eq!(inherited["sources"]["tab_title.tab_title"], team);
    assert_eq!(inherited["parent"]["kind"], "default_profile");
    assert!(
        effective["settings"].get("rdp").is_none() && effective["settings"].get("telnet").is_none(),
        "a group the protocol does not use is left out"
    );
    assert!(effective["notices"].as_array().expect("notices").is_empty());
    let stored = f
        .call("sessions.get", json!({ "id": inheriting["id"] }))
        .await
        .expect("get");
    assert!(
        stored["protocol"].get("port").is_none_or(Value::is_null),
        "sessions.get shows only what the session stores: {stored}"
    );
}

#[tokio::test]
async fn profile_tags_are_checked_on_write_and_apply_to_a_tagged_session() {
    let f = fixture();
    let refused = f
        .make(
            "protocol_ssh",
            json!({ "kind": "protocol_ssh", "name": "Bad", "tags": ["a,b"] }),
        )
        .await
        .expect_err("a comma");
    assert_eq!(refused.kind, ErrorKind::InvalidRequest);
    let created = f
        .make(
            "protocol_ssh",
            json!({ "kind": "protocol_ssh", "name": "Lab", "tags": [" lab ", "Lab", "lab"],
                "endpoint": { "port": 2222 } }),
        )
        .await
        .expect("clean tags");
    assert_eq!(created["tags"], json!(["Lab", "lab"]));
    let mut edited = created.clone();
    edited["tags"] = json!(["lab", "x\ny"]);
    let refused = f
        .call(
            "profiles.update",
            json!({ "kind": "protocol_ssh", "id": created["id"], "profile": edited }),
        )
        .await
        .expect_err("a control character");
    assert_eq!(refused.kind, ErrorKind::InvalidRequest);

    let tagged = f
        .call(
            "sessions.create",
            json!({ "name": "tagged", "tags": ["lab"], "protocol": { "protocol": "Ssh", "host": "h" } }),
        )
        .await
        .expect("session");
    let other_case = f
        .call(
            "sessions.create",
            json!({ "name": "other", "tags": ["LAB"], "protocol": { "protocol": "Ssh", "host": "h" } }),
        )
        .await
        .expect("session");

    let effective = f.effective(&tagged).await;
    let applied =
        json!({ "kind": "tag_profile", "id": created["id"], "name": "Lab", "tag": "lab" });
    assert_eq!(effective["parent"], applied);
    assert_eq!(effective["settings"]["endpoint"]["port"], 2222);
    assert_eq!(
        effective["sources"]["endpoint.port"],
        json!({ "source": "tag_profile", "id": created["id"], "name": "Lab", "tag": "lab" })
    );
    assert_eq!(f.effective(&other_case).await["parent"]["kind"], "none");
}

#[tokio::test]
async fn get_effective_names_the_tag_that_gives_an_unset_credential_and_never_its_label() {
    use transitus_core::profiles::protocol::{TagCredentials, TaggedCredential};

    let lab = CredentialRef::random();
    let f = fixture_with(
        LockedFields::default(),
        FakeHost {
            tagged: Some(TagCredentials::known(vec![TaggedCredential {
                id: lab,
                label: Some("LABEL-SENTINEL".into()),
                tags: vec!["lab".into()],
            }])),
            ..FakeHost::default()
        },
    );
    let tagged = f
        .call(
            "sessions.create",
            json!({ "name": "t", "tags": ["lab"], "protocol": { "protocol": "Ssh", "host": "h" } }),
        )
        .await
        .expect("session");
    let none = f
        .call(
            "sessions.create",
            json!({ "name": "n", "tags": ["lab"], "protocol": {
                "protocol": "Ssh", "host": "h", "credential": "none" } }),
        )
        .await
        .expect("session");

    let effective = f.effective(&tagged).await;

    assert_eq!(
        effective["settings"]["login"]["credential"],
        json!(lab.0.to_string())
    );
    assert_eq!(
        effective["sources"]["login.credential"],
        json!({ "source": "tag_credential", "id": lab.0.to_string(), "tag": "lab" })
    );
    assert!(!effective.to_string().contains("LABEL-SENTINEL"));
    let kept = f.effective(&none).await;
    assert_eq!(kept["settings"]["login"]["credential"], json!("none"));
    assert_eq!(
        kept["sources"]["login.credential"],
        json!({ "source": "session" })
    );
}

#[tokio::test]
async fn get_effective_of_a_missing_profile_notes_it_and_never_carries_a_secret() {
    let f = fixture();
    let credential = CredentialRef::random();
    let created = f
        .call(
            "sessions.create",
            json!({ "name": "s", "protocol": {
                "protocol": "Ssh", "host": "h", "credential": credential.0.to_string(),
            } }),
        )
        .await
        .expect("create");
    let mut stored = f.stored_session(&created);
    stored.protocol_profile = Some(ProtocolProfileId(uuid::Uuid::new_v4()));
    TypedStore::<Stored>::open(f.dir.path(), 1)
        .expect("store")
        .save(&stored)
        .expect("save");

    let effective = f.effective(&created).await;

    assert_eq!(effective["parent"], json!({ "kind": "none" }));
    assert_eq!(effective["notices"].as_array().expect("notices").len(), 1);
    assert_eq!(
        effective["settings"]["login"]["credential"],
        json!(credential.0.to_string()),
        "the vault id and nothing else"
    );
    assert_eq!(
        effective["sources"]["login.credential"],
        json!({ "source": "session" })
    );
    let text = effective.to_string();
    assert!(
        !text.contains("password") && !text.contains("secret"),
        "{text}"
    );
    let missing = f
        .call(
            "sessions.get_effective",
            json!({ "id": SessionId::random().0.to_string() }),
        )
        .await
        .expect_err("no such session");
    assert_eq!(missing.kind, ErrorKind::NotFound);
}

#[tokio::test]
async fn a_telnet_profile_default_reaches_a_session_that_names_none() {
    let f = fixture();
    let mut profile = TelnetProtocolProfile::empty("Lab telnet".into());
    profile.telnet.terminal_type = Some("vt100".into());
    ProfileStore::<TelnetProtocolProfile>::open(f.dir.path())
        .expect("store")
        .save(&profile)
        .expect("save");
    f.set_default("protocol_telnet", &json!(profile.id.0.to_string()))
        .await
        .expect("default");
    let session = f
        .call(
            "sessions.create",
            json!({ "name": "t", "protocol": telnet_protocol() }),
        )
        .await
        .expect("session");

    let effective = f.effective(&session).await;

    assert_eq!(effective["settings"]["telnet"]["terminal_type"], "vt100");
    assert_eq!(
        effective["sources"]["telnet.terminal_type"]["source"],
        "default_profile"
    );
}

const PROVIDED_ID: &str = "0b9c1f9e-5a4d-4e43-9b0e-2f7c1d6a9e01";

/// The API with the admin policy providing the SSH profile "Jump" (agent forwarding on).
fn providing_fixture(locked: LockedFields) -> Fixture {
    let (profile, _) = transitus_core::settings::ProvidedProfile::from_text(&format!(
        "{{ protocol = \"ssh\", id = \"{PROVIDED_ID}\", name = \"Jump\", \
         ssh_extras = {{ agent_forwarding = true }} }}"
    ))
    .expect("parses");
    let mut provided = transitus_core::settings::ProvidedProfiles::default();
    provided.admit(profile).expect("admitted");
    let dir = tempfile::tempdir().expect("tempdir");
    let host = Arc::new(FakeHost::default());
    let api = Api::open(dir.path(), locked, host.clone())
        .expect("open")
        .with_provided_profiles(provided);
    Fixture { dir, host, api }
}

#[tokio::test]
async fn a_provided_profile_is_listed_as_managed_and_refuses_every_write() {
    let f = providing_fixture(LockedFields::default());
    let listed = f
        .call("profiles.list", json!({ "kind": "protocol_ssh" }))
        .await
        .expect("list");
    let summaries = listed.as_array().expect("an array");
    let jump = summaries
        .iter()
        .find(|summary| summary["id"] == json!(PROVIDED_ID))
        .expect("listed");
    assert_eq!(jump["managed"], json!(true));
    assert!(jump.get("builtin").is_none(), "false is left out");
    let builtin = summaries
        .iter()
        .find(|summary| summary["name"] == json!(builtin_name("protocol_ssh")))
        .expect("the built-in");
    assert_eq!(builtin["builtin"], json!(true));
    assert!(builtin.get("managed").is_none());

    let read = f
        .call(
            "profiles.get",
            json!({ "kind": "protocol_ssh", "id": PROVIDED_ID }),
        )
        .await
        .expect("get");
    let mut changed = read.clone();
    changed["name"] = json!("Mine");
    let update = f
        .call(
            "profiles.update",
            json!({ "kind": "protocol_ssh", "id": PROVIDED_ID, "profile": changed }),
        )
        .await
        .expect_err("read-only");
    let delete = f
        .call(
            "profiles.delete",
            json!({ "kind": "protocol_ssh", "id": PROVIDED_ID }),
        )
        .await
        .expect_err("read-only");
    for err in [update, delete] {
        assert_eq!(err.kind, ErrorKind::InvalidRequest);
        assert!(
            err.message
                .contains("provided by your administrator and is read-only"),
            "{err}"
        );
    }

    let mut copy = read.clone();
    copy["name"] = json!("Jump copy");
    let created = f.make("protocol_ssh", copy).await.expect("create");
    assert_ne!(created["id"], json!(PROVIDED_ID));
    let unchanged = f
        .call(
            "profiles.get",
            json!({ "kind": "protocol_ssh", "id": PROVIDED_ID }),
        )
        .await
        .expect("get");
    assert_eq!(unchanged, read);

    f.call(
        "profiles.set_default",
        json!({ "kind": "protocol_ssh", "id": PROVIDED_ID }),
    )
    .await
    .expect("a managed profile can be the default");
    let default = f
        .call("profiles.get_default", json!({ "kind": "protocol_ssh" }))
        .await
        .expect("default");
    assert_eq!(default["managed"], json!(true));
}

#[tokio::test]
async fn a_copy_of_a_provided_profile_that_sets_a_locked_unit_is_refused() {
    let f = providing_fixture(agent_locked());
    let mut copy = f
        .call(
            "profiles.get",
            json!({ "kind": "protocol_ssh", "id": PROVIDED_ID }),
        )
        .await
        .expect("get");
    copy["name"] = json!("Jump copy");

    let err = f
        .make("protocol_ssh", copy)
        .await
        .expect_err("the lock wins");

    assert_eq!(err.kind, ErrorKind::PermissionDenied, "{err}");
    assert_eq!(
        f.listed("protocol_ssh").await.len(),
        2,
        "the built-in and Jump"
    );
}

#[tokio::test]
async fn get_effective_applies_the_baseline_logging_default_as_policy() {
    let dir = tempfile::tempdir().expect("tempdir");
    let host = Arc::new(FakeHost::default());
    let api = Api::open(dir.path(), LockedFields::default(), host.clone())
        .expect("open")
        .with_baseline(transitus_core::profiles::PolicyBaseline {
            session_logging_default: Some(true),
            ..Default::default()
        });
    let locked = Fixture { dir, host, api };
    let plain = fixture();
    let request = json!({ "name": "s", "protocol": { "protocol": "Ssh", "host": "h" } });

    let managed = locked.call("sessions.create", request.clone()).await;
    let managed = locked.effective(&managed.expect("create")).await;
    let unmanaged = plain.call("sessions.create", request).await;
    let unmanaged = plain.effective(&unmanaged.expect("create")).await;

    assert_eq!(managed["settings"]["terminal"]["logging"], "on");
    assert_eq!(
        managed["sources"]["terminal.logging"],
        json!({ "source": "policy" })
    );
    assert_eq!(unmanaged["settings"]["terminal"]["logging"], "off");
    assert_eq!(
        unmanaged["sources"]["terminal.logging"],
        json!({ "source": "built_in" })
    );
}

#[tokio::test]
async fn get_effective_reports_the_admin_scrollback_cap_while_the_stored_value_stays() {
    let dir = tempfile::tempdir().expect("tempdir");
    let mut profile = SshProtocolProfile::empty("History".into());
    profile.terminal.scrollback_lines = Some(50_000);
    save_ssh(dir.path(), &profile);
    Profiles::<SshProtocolProfile>::open(dir.path())
        .expect("open")
        .set_default(Some(profile.id))
        .expect("default");
    let host = Arc::new(FakeHost::default());
    let open = |cap: Option<u32>| {
        Api::open(dir.path(), LockedFields::default(), host.clone())
            .expect("open")
            .with_scrollback_cap(cap)
    };
    let effective_of = |api: Api, id: Value| async move {
        let request =
            Request::from_json("sessions.get_effective", json!({ "id": id })).expect("a request");
        api.call(request, &CancelToken::new())
            .await
            .expect("get_effective")
    };
    let created = {
        let request = Request::from_json(
            "sessions.create",
            json!({ "name": "big", "protocol": { "protocol": "Ssh", "host": "h" } }),
        )
        .expect("a request");
        open(None)
            .call(request, &CancelToken::new())
            .await
            .expect("create")
    };

    let capped = effective_of(open(Some(10_000)), created["id"].clone()).await;
    assert_eq!(capped["settings"]["terminal"]["scrollback_lines"], 10_000);
    assert_eq!(
        capped["sources"]["terminal.scrollback_lines"],
        json!({ "source": "policy" })
    );

    let roomy = effective_of(open(Some(100_000)), created["id"].clone()).await;
    assert_eq!(roomy["settings"]["terminal"]["scrollback_lines"], 50_000);
    assert_eq!(
        roomy["sources"]["terminal.scrollback_lines"]["source"], "default_profile",
        "a cap above the value changes nothing"
    );

    let free = effective_of(open(None), created["id"].clone()).await;
    assert_eq!(free["settings"]["terminal"]["scrollback_lines"], 50_000);

    let kept = Profiles::<SshProtocolProfile>::open(dir.path())
        .expect("open")
        .store
        .load(profile.id)
        .expect("load");
    assert_eq!(
        kept.terminal.scrollback_lines,
        Some(50_000),
        "the profile keeps what was stored"
    );
}
