use std::path::Path;

use serde_json::{Value, json};
use transitus_core::model::{ProxyChoice, ProxyRef, SshProtocolProfile};
use transitus_core::profiles::{ProfileLayer, ProfileStore, Profiles};

use super::*;

/// Stores `profile` and makes it the SSH default.
fn store_default(dir: &Path, profile: &SshProtocolProfile) {
    ProfileStore::<SshProtocolProfile>::open(dir)
        .expect("open the store")
        .save(profile)
        .expect("save the profile");
    Profiles::<SshProtocolProfile>::open(dir)
        .expect("open the profiles")
        .set_default(Some(profile.id))
        .expect("save the default");
}

fn agent_profile() -> SshProtocolProfile {
    let mut profile = SshProtocolProfile::empty("agent".into());
    profile.ssh_extras.agent_forwarding = Some(true);
    profile
}

fn agent_locked() -> LockedFields {
    LockedFields {
        ssh_agent_forwarding: true,
        ..LockedFields::default()
    }
}

fn through_socks() -> Value {
    json!({ "kind": "Socks", "value": { "host": "p", "port": 1080, "credential": null } })
}

impl Fixture {
    async fn new_session(&self, name: &str, protocol: Value) -> Result<Value, ApiError> {
        self.call(
            "sessions.create",
            json!({ "name": name, "folder": null, "protocol": protocol }),
        )
        .await
    }

    async fn update(&self, session: &Value) -> Result<Value, ApiError> {
        self.call("sessions.update", json!({ "session": session }))
            .await
    }
}

fn ssh_with(edit: impl FnOnce(&mut Value)) -> Value {
    let mut protocol = ssh_protocol();
    edit(&mut protocol);
    protocol
}

#[tokio::test]
async fn a_new_session_that_inherits_a_locked_on_value_from_the_default_profile_is_refused() {
    let f = fixture_with(agent_locked(), FakeHost::default());

    f.new_session("before", ssh_protocol())
        .await
        .expect("no profile yet");
    store_default(f.dir.path(), &agent_profile());
    let denied = f
        .new_session("after", ssh_protocol())
        .await
        .expect_err("locked");

    assert_eq!(denied.kind, ErrorKind::PermissionDenied);
    assert_eq!(
        denied.message,
        "SSH agent forwarding is locked by the administrator policy"
    );
    let own_off = ssh_with(|p| p["options"] = json!({ "agent_forwarding": false }));
    f.new_session("off", own_off)
        .await
        .expect("a session that turns it off itself");
}

#[tokio::test]
async fn resetting_a_unit_to_inherited_is_refused_when_the_profile_value_is_locked_on() {
    let f = fixture_with(agent_locked(), FakeHost::default());
    let own_off = ssh_with(|p| p["options"] = json!({ "agent_forwarding": false }));
    let created = f.new_session("s", own_off).await.expect("create");
    store_default(f.dir.path(), &agent_profile());

    let mut renamed = created.clone();
    renamed["name"] = json!("renamed");
    f.update(&renamed)
        .await
        .expect("an edit that leaves the unit alone");
    let mut reset = renamed.clone();
    reset["protocol"]["options"] = json!({});
    let denied = f.update(&reset).await.expect_err("locked");

    assert_eq!(denied.kind, ErrorKind::PermissionDenied);
}

#[tokio::test]
async fn a_session_write_that_closes_a_loop_through_a_profile_is_refused_by_name() {
    let f = fixture();
    let jump = f
        .new_session("jump", ssh_with(|p| p["proxy"] = through_socks()))
        .await
        .expect("jump");
    let mut profile = SshProtocolProfile::empty("via jump".into());
    profile.connect_through.connect_through = Some(ProxyChoice::Via(ProxyRef::Session(
        serde_json::from_value(jump["id"].clone()).expect("id"),
    )));
    store_default(f.dir.path(), &profile);
    f.new_session("inside", ssh_protocol())
        .await
        .expect("a chain that ends at the socks proxy");

    let mut direct = jump.clone();
    direct["protocol"]["proxy"] = Value::Null;
    let refused = f.update(&direct).await.expect_err("loop");
    let mut renamed = jump.clone();
    renamed["name"] = json!("renamed");

    assert_eq!(refused.kind, ErrorKind::InvalidRequest);
    assert!(
        refused.message.contains("jump -> jump"),
        "{}",
        refused.message
    );
    f.update(&renamed)
        .await
        .expect("an edit that keeps the direction");
}

#[tokio::test]
async fn a_profile_write_is_checked_for_locks_and_for_loops() {
    let f = fixture_with(agent_locked(), FakeHost::default());
    let store = f.api.store();
    let session = f.new_session("s", ssh_protocol()).await.expect("session");

    let denied = store
        .check_protocol_profile(&ProfileLayer::from(&agent_profile()))
        .expect_err("locked");
    let mut loops = SshProtocolProfile::empty("loops".into());
    store_default(f.dir.path(), &loops);
    loops.connect_through.connect_through = Some(ProxyChoice::Via(ProxyRef::Session(
        serde_json::from_value(session["id"].clone()).expect("id"),
    )));
    let looped = store
        .check_protocol_profile(&ProfileLayer::from(&loops))
        .expect_err("loop");

    assert_eq!(denied.kind, ErrorKind::PermissionDenied);
    assert_eq!(looped.kind, ErrorKind::InvalidRequest);
    assert!(looped.message.contains("s -> s"), "{}", looped.message);
    let plain = SshProtocolProfile::empty("fine".into());
    store
        .check_protocol_profile(&ProfileLayer::from(&plain))
        .expect("a profile that sets nothing");
}
