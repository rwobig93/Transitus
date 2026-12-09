use std::time::Duration;

use serde_json::{Value, json};
use transitus_core::model::{
    ButtonBar, ColorProfile, HighlightProfile, KeepaliveProfile, KeepaliveProfileId, ProfileChoice,
    Session, SshConfigProfile, TerminalSettings,
};
use transitus_core::profiles::{ProfileKind as CoreKind, ProfileValidator, Profiles};
use transitus_core::storage::TypedStore;
use uuid::Uuid;

use super::*;
use crate::api::model::ProfileKind;

/// A profile as a caller sends it: the stored form plus the `kind` tag.
fn tagged(kind: &str, profile: &impl Serialize) -> Value {
    let mut value = serde_json::to_value(profile).expect("serialize");
    value["kind"] = json!(kind);
    value
}

fn keepalive(name: &str) -> Value {
    let mut profile = KeepaliveProfile::blank(name.to_owned());
    profile.protocol_keepalive = Some(Duration::from_secs(30));
    tagged("keepalive", &profile)
}

fn color(name: &str) -> Value {
    tagged("color", &ColorProfile::blank(name.to_owned()))
}

impl Fixture {
    async fn create(&self, kind: &str, profile: Value) -> Result<Value, ApiError> {
        self.call(
            "profiles.create",
            json!({ "kind": kind, "profile": profile }),
        )
        .await
    }

    /// The names of the profiles of `kind` that are not built in.
    async fn names(&self, kind: &str) -> Vec<String> {
        self.summaries(kind)
            .await
            .iter()
            .filter(|entry| entry["builtin"] != json!(true))
            .map(|entry| entry["name"].as_str().expect("name").to_owned())
            .collect()
    }

    async fn summaries(&self, kind: &str) -> Vec<Value> {
        let listed = self
            .call("profiles.list", json!({ "kind": kind }))
            .await
            .expect("list");
        listed.as_array().expect("array").clone()
    }

    /// Saves a session whose keepalive profile is `profile`.
    async fn session_using_keepalive(&self, profile: &Value, name: &str) -> Session {
        let id = KeepaliveProfileId(profile["id"].as_str().expect("id").parse().expect("uuid"));
        let folder = self.folder(name, None).await;
        let created = self
            .call(
                "sessions.create",
                json!({ "name": name, "folder": folder["id"], "protocol": ssh_protocol() }),
            )
            .await
            .expect("session");
        let store = TypedStore::<Session>::open(self.dir.path(), 1).expect("store");
        let created: SessionId = serde_json::from_value(created["id"].clone()).expect("id");
        let mut session = store.load(created).expect("load").into_value();
        session.terminal = TerminalSettings {
            keepalive_profile: Some(ProfileChoice::Use(id)),
            ..TerminalSettings::default()
        };
        store.save(&session).expect("save");
        session
    }

    fn keepalive_of(&self, session: &Session) -> Option<KeepaliveProfileId> {
        TypedStore::<Session>::open(self.dir.path(), 1)
            .expect("store")
            .load(session.id)
            .expect("load")
            .into_value()
            .terminal
            .keepalive_profile
            .and_then(ProfileChoice::id)
    }
}

/// A host check that refuses every SSH algorithm profile.
struct Veto;

impl ProfileValidator<SshConfigProfile> for Veto {
    fn validate(&self, _: &SshConfigProfile) -> Result<(), Vec<String>> {
        Err(vec!["kex `x` is not supported".to_owned()])
    }
}

#[tokio::test]
async fn a_created_profile_gets_a_fresh_id_and_is_what_the_gui_store_reads_back() {
    let f = fixture();
    let sent = KeepaliveProfile::blank("Lab".to_owned());
    let mut payload = tagged("keepalive", &sent);
    payload["schema_version"] = json!(99);

    let created = f.create("keepalive", payload).await.expect("create");

    assert_ne!(
        created["id"],
        json!(sent.id.0.to_string()),
        "the id is the API's"
    );
    assert_eq!(
        created["schema_version"],
        json!(KeepaliveProfile::SCHEMA_VERSION)
    );
    let id = created["id"].as_str().expect("id").parse().expect("uuid");
    let stored = Profiles::<KeepaliveProfile>::open(f.dir.path())
        .expect("open")
        .store
        .load(KeepaliveProfileId(id))
        .expect("stored");
    assert_eq!(tagged("keepalive", &stored), created);
    let read = f
        .call(
            "profiles.get",
            json!({ "kind": "keepalive", "id": id.to_string() }),
        )
        .await
        .expect("get");
    assert_eq!(read, created);
    assert_eq!(f.names("keepalive").await, ["Lab"]);
}

#[tokio::test]
async fn every_kind_round_trips_through_create_and_get() {
    let f = fixture();
    let bar = ButtonBar::blank("Diagnostics".to_owned());
    let mut bar = tagged("button_bar", &bar);
    bar["buttons"] = json!([{ "label": "Ping", "action": { "SendString": "ping {host}\\r" } }]);
    let highlight = json!({
        "kind": "highlight", "id": Uuid::nil(), "name": "Errors", "schema_version": 1,
        "rules": [{ "regex": "ERROR", "enabled": true, "fg": null, "bg": null, "style": "BOLD | UNDERLINE" }],
    });
    let ssh = tagged("ssh_config", &SshConfigProfile::blank("Modern".to_owned()));
    let cases = [
        ("color", color("Solarized")),
        ("highlight", highlight),
        ("keepalive", keepalive("Idle")),
        ("ssh_config", ssh),
        ("button_bar", bar),
    ];

    for (kind, payload) in cases {
        let created = f.create(kind, payload.clone()).await.expect(kind);
        let read = f
            .call("profiles.get", json!({ "kind": kind, "id": created["id"] }))
            .await
            .expect(kind);

        assert_eq!(read, created, "{kind}");
        assert_eq!(created["kind"], kind);
        assert_eq!(created["name"], payload["name"], "{kind}");
        let own = payload["name"].as_str().expect("name").to_owned();
        let listed = f.names(kind).await;
        assert!(listed.contains(&own), "{kind}");
        if kind != "highlight" {
            assert_eq!(listed, [own], "{kind}");
        }
    }
}

#[tokio::test]
async fn highlight_palette_and_role_colours_are_stored_and_an_unknown_role_refused() {
    let f = fixture();
    let profile = |name: &str, fg: Value, bg: Value| {
        json!({
            "kind": "highlight", "name": name,
            "rules": [
                { "regex": "OK", "enabled": true, "fg": null, "bg": null, "style": "" },
                { "regex": "ERROR", "enabled": true, "fg": fg, "bg": bg, "style": "" },
            ],
        })
    };

    let created = f
        .create(
            "highlight",
            profile(
                "Palette",
                json!({ "palette": 9 }),
                json!({ "role": "danger" }),
            ),
        )
        .await
        .expect("palette and role");
    assert_eq!(created["rules"][1]["fg"], json!({ "palette": 9 }));
    assert_eq!(created["rules"][1]["bg"], json!({ "role": "danger" }));
    assert_eq!(created["schema_version"], 2);
    let plain = f
        .create(
            "highlight",
            profile("Plain", json!({ "r": 1, "g": 2, "b": 3 }), Value::Null),
        )
        .await
        .expect("rgb");
    assert_eq!(plain["schema_version"], 1, "older builds still read it");

    let unknown = f
        .create(
            "highlight",
            profile("Unknown", Value::Null, json!({ "role": "nope" })),
        )
        .await
        .expect_err("unknown role");
    assert_eq!(unknown.kind, ErrorKind::InvalidRequest, "{unknown}");
    assert!(!f.names("highlight").await.contains(&"Unknown".to_owned()));
}

#[tokio::test]
async fn a_profile_of_another_kind_than_the_request_names_is_refused() {
    let f = fixture();

    let err = f
        .create("color", keepalive("Idle"))
        .await
        .expect_err("mismatch");

    assert_eq!(err.kind, ErrorKind::InvalidRequest);
    assert!(
        err.message.contains("keepalive") && err.message.contains("color"),
        "{err}"
    );
    assert!(f.names("color").await.is_empty());
    assert!(f.names("keepalive").await.is_empty());
}

#[tokio::test]
async fn a_malformed_profile_is_refused_before_anything_is_stored() {
    let f = fixture();
    let mut bad_color = color("Neon");
    bad_color["palette"][3]["r"] = json!(300);
    let mut short_palette = color("Short");
    short_palette["palette"] = json!([]);
    let mut bad_bar = tagged("button_bar", &ButtonBar::blank("Bar".to_owned()));
    bad_bar["buttons"] = json!([{ "label": "x", "action": { "SendString": "{nosuchtoken}" } }]);

    for (kind, profile) in [
        ("color", bad_color),
        ("color", short_palette),
        ("button_bar", bad_bar),
    ] {
        let err = f.create(kind, profile).await.expect_err(kind);
        assert_eq!(err.kind, ErrorKind::InvalidRequest, "{kind}: {err}");
    }
    assert!(f.names("color").await.is_empty());
    assert!(f.names("button_bar").await.is_empty());
}

#[tokio::test]
async fn names_follow_the_editors_rules_and_may_not_repeat_within_a_kind() {
    let f = fixture();
    let first = f.create("color", color("Solarized")).await.expect("first");

    let repeated = f
        .create("color", color("  SOLARIZED "))
        .await
        .expect_err("taken");
    let blank = f.create("color", color("   ")).await.expect_err("blank");
    let long = f
        .create("color", color(&"n".repeat(81)))
        .await
        .expect_err("long");
    let other_kind = f.create("keepalive", keepalive("Solarized")).await;
    let rename_to_self = f
        .call(
            "profiles.update",
            json!({ "kind": "color", "id": first["id"], "profile": color("Solarized ") }),
        )
        .await
        .expect("a profile keeps its own name");

    for err in [&repeated, &blank, &long] {
        assert_eq!(err.kind, ErrorKind::InvalidRequest, "{err}");
    }
    assert!(repeated.message.contains("already"), "{repeated}");
    assert!(other_kind.is_ok(), "names are per kind");
    assert_eq!(rename_to_self["name"], "Solarized", "stored trimmed");
    assert_eq!(f.names("color").await, ["Solarized"]);
}

#[tokio::test]
async fn core_limits_apply_without_a_host_validator() {
    let f = fixture();
    let mut profile = KeepaliveProfile::blank("Fast".to_owned());
    profile.protocol_keepalive = Some(Duration::ZERO);

    let err = f
        .create("keepalive", tagged("keepalive", &profile))
        .await
        .expect_err("a zero interval");

    assert_eq!(err.kind, ErrorKind::InvalidRequest);
    assert!(err.message.contains("interval"), "{err}");
    assert!(f.names("keepalive").await.is_empty());
}

#[tokio::test]
async fn the_hosts_validator_decides_what_a_profile_may_hold() {
    let validators = ProfileValidators::default().with_ssh_config(Veto);
    let f = fixture_with(
        LockedFields::default(),
        FakeHost {
            validators,
            ..FakeHost::default()
        },
    );
    let ssh = tagged("ssh_config", &SshConfigProfile::blank("Lab".to_owned()));

    let refused = f.create("ssh_config", ssh).await.expect_err("vetoed");
    let other_kind = f.create("color", color("Fine")).await;

    assert_eq!(refused.kind, ErrorKind::InvalidRequest);
    assert!(
        refused.message.contains("kex `x` is not supported"),
        "{refused}"
    );
    assert!(
        f.names("ssh_config").await.is_empty(),
        "nothing was written"
    );
    assert!(other_kind.is_ok());
}

#[tokio::test]
async fn an_update_replaces_the_named_profile_and_ignores_the_id_inside() {
    let f = fixture();
    let created = f
        .create("keepalive", keepalive("Idle"))
        .await
        .expect("create");
    let other = f
        .create("keepalive", keepalive("Other"))
        .await
        .expect("other");
    let mut changed = keepalive("Idle");
    changed["id"] = other["id"].clone();
    changed["protocol_keepalive"] = json!({ "secs": 45, "nanos": 0 });

    let updated = f
        .call(
            "profiles.update",
            json!({ "kind": "keepalive", "id": created["id"], "profile": changed }),
        )
        .await
        .expect("update");

    assert_eq!(updated["id"], created["id"]);
    assert_eq!(
        updated["protocol_keepalive"],
        json!({ "secs": 45, "nanos": 0 })
    );
    let untouched = f
        .call(
            "profiles.get",
            json!({ "kind": "keepalive", "id": other["id"] }),
        )
        .await
        .expect("other");
    assert_eq!(untouched, other);
}

#[tokio::test]
async fn an_unknown_profile_is_not_found_by_every_method() {
    let f = fixture();
    let missing = Uuid::new_v4().to_string();

    for (method, params) in [
        ("profiles.get", json!({ "kind": "color", "id": missing })),
        (
            "profiles.update",
            json!({ "kind": "color", "id": missing, "profile": color("A") }),
        ),
        ("profiles.delete", json!({ "kind": "color", "id": missing })),
        (
            "profiles.set_default",
            json!({ "kind": "button_bar", "id": missing }),
        ),
    ] {
        let err = f.call(method, params).await.expect_err(method);
        assert_eq!(err.kind, ErrorKind::NotFound, "{method}: {err}");
    }
    assert!(
        f.names("color").await.is_empty(),
        "an update does not create"
    );
}

#[tokio::test]
async fn deleting_a_profile_sessions_use_needs_a_replacement_and_reports_the_reassigned() {
    let f = fixture();
    let doomed = f
        .create("keepalive", keepalive("Doomed"))
        .await
        .expect("doomed");
    let heir = f
        .create("keepalive", keepalive("Heir"))
        .await
        .expect("heir");
    let first = f.session_using_keepalive(&doomed, "a").await;
    let second = f.session_using_keepalive(&doomed, "b").await;
    let delete = |extra: Value| {
        let mut params = json!({ "kind": "keepalive", "id": doomed["id"] });
        params
            .as_object_mut()
            .expect("object")
            .extend(extra.as_object().expect("object").clone());
        f.call("profiles.delete", params)
    };

    let refused = delete(json!({})).await.expect_err("in use");
    let both = delete(json!({ "replacement": heir["id"], "use_default": true }))
        .await
        .expect_err("both");
    let unknown = delete(json!({ "replacement": Uuid::new_v4().to_string() }))
        .await
        .expect_err("no such replacement");
    let itself = delete(json!({ "replacement": doomed["id"] }))
        .await
        .expect_err("itself");

    for err in [&refused, &both, &unknown, &itself] {
        assert_eq!(err.kind, ErrorKind::InvalidRequest, "{err}");
    }
    assert!(
        refused.message.contains("2 saved sessions") && refused.message.contains("a, b"),
        "{refused}"
    );
    assert_eq!(f.names("keepalive").await.len(), 2, "nothing was deleted");
    assert!(f.keepalive_of(&first).is_some());

    let done = delete(json!({ "replacement": heir["id"] }))
        .await
        .expect("delete");

    assert_eq!(done, json!({ "reassigned": 2 }));
    let heir_id = KeepaliveProfileId(heir["id"].as_str().expect("id").parse().expect("uuid"));
    assert_eq!(f.keepalive_of(&first), Some(heir_id));
    assert_eq!(f.keepalive_of(&second), Some(heir_id));
    assert_eq!(f.names("keepalive").await, ["Heir"]);
}

#[tokio::test]
async fn use_default_points_sessions_at_the_default_and_an_unused_profile_deletes_plainly() {
    let f = fixture();
    let doomed = f
        .create("keepalive", keepalive("Doomed"))
        .await
        .expect("doomed");
    let unused = f
        .create("keepalive", keepalive("Unused"))
        .await
        .expect("unused");
    let session = f.session_using_keepalive(&doomed, "a").await;

    let done = f
        .call(
            "profiles.delete",
            json!({ "kind": "keepalive", "id": doomed["id"], "use_default": true }),
        )
        .await
        .expect("delete");
    let plain = f
        .call(
            "profiles.delete",
            json!({ "kind": "keepalive", "id": unused["id"] }),
        )
        .await
        .expect("delete unused");

    assert_eq!(done, json!({ "reassigned": 1 }));
    assert_eq!(plain, json!({ "reassigned": 0 }));
    assert_eq!(f.keepalive_of(&session), None);
    assert!(f.names("keepalive").await.is_empty());
}

fn bar(name: &str) -> Value {
    tagged("button_bar", &ButtonBar::blank(name.to_owned()))
}

#[tokio::test]
async fn the_kinds_whose_default_moved_to_protocol_profiles_refuse_both_default_calls() {
    let f = fixture();
    let profile = f
        .create("keepalive", keepalive("Probe"))
        .await
        .expect("create");
    for (kind, protocols) in [
        (
            "color",
            "kinds protocol_ssh, protocol_telnet, protocol_serial, protocol_local_shell",
        ),
        (
            "highlight",
            "kinds protocol_ssh, protocol_telnet, protocol_serial, protocol_local_shell",
        ),
        (
            "keepalive",
            "kinds protocol_ssh, protocol_sftp, protocol_scp, protocol_telnet",
        ),
        (
            "ssh_config",
            "kinds protocol_ssh, protocol_sftp, protocol_scp",
        ),
    ] {
        let id = (kind == "keepalive").then(|| profile["id"].clone());
        for (method, params) in [
            ("profiles.set_default", json!({ "kind": kind, "id": id })),
            ("profiles.set_default", json!({ "kind": kind })),
            ("profiles.get_default", json!({ "kind": kind })),
        ] {
            let err = f.call(method, params).await.expect_err(method);
            assert_eq!(
                err.kind,
                ErrorKind::InvalidRequest,
                "{method} {kind}: {err}"
            );
            assert!(
                err.message.contains("defaults moved to protocol profiles")
                    && err.message.contains(protocols),
                "{method} {kind}: {}",
                err.message
            );
        }
    }
    assert_eq!(
        Profiles::<KeepaliveProfile>::open(f.dir.path())
            .expect("open")
            .default_id(),
        None
    );
}

#[tokio::test]
async fn the_default_is_set_cleared_and_dropped_with_its_profile() {
    let f = fixture();
    let first = f.create("button_bar", bar("First")).await.expect("first");
    let second = f.create("button_bar", bar("Second")).await.expect("second");
    let default_id = || {
        Profiles::<ButtonBar>::open(f.dir.path())
            .expect("open")
            .default_id()
            .map(|id| id.0.to_string())
    };
    let set = |id: &Value| {
        f.call(
            "profiles.set_default",
            json!({ "kind": "button_bar", "id": id }),
        )
    };

    set(&first["id"]).await.expect("set");
    assert_eq!(default_id().as_deref(), first["id"].as_str());
    set(&second["id"]).await.expect("replace");
    assert_eq!(default_id().as_deref(), second["id"].as_str());
    f.call("profiles.set_default", json!({ "kind": "button_bar" }))
        .await
        .expect("clear");
    assert_eq!(default_id(), None);

    set(&first["id"]).await.expect("set again");
    f.call(
        "profiles.delete",
        json!({ "kind": "button_bar", "id": first["id"] }),
    )
    .await
    .expect("delete the default");
    assert_eq!(default_id(), None, "deleting the default clears it");
}

#[tokio::test]
async fn a_button_bar_default_is_the_bar_assignments_default() {
    let f = fixture();
    let bar = f.create("button_bar", bar("Main")).await.expect("bar");

    f.call(
        "profiles.set_default",
        json!({ "kind": "button_bar", "id": bar["id"] }),
    )
    .await
    .expect("set");

    let defaults = Profiles::<ButtonBar>::open(f.dir.path()).expect("open");
    assert_eq!(
        defaults.default_id().map(|id| id.0.to_string()).as_deref(),
        bar["id"].as_str()
    );
    let listed = f.call("button_bars.list", Value::Null).await.expect("bars");
    assert_eq!(
        listed[0]["name"], "Main",
        "the bar shows in the bar list too"
    );
}

#[tokio::test]
async fn profile_writes_publish_events_carrying_ids_only() {
    let f = fixture();
    let mut events = f.api.events().subscribe();

    let created = f.create("button_bar", bar("Main")).await.expect("create");
    f.call(
        "profiles.set_default",
        json!({ "kind": "button_bar", "id": created["id"] }),
    )
    .await
    .expect("default");
    f.call(
        "profiles.delete",
        json!({ "kind": "button_bar", "id": created["id"] }),
    )
    .await
    .expect("delete");

    let id: Uuid = created["id"].as_str().expect("id").parse().expect("uuid");
    let changed = Event::ProfileChanged {
        kind: ProfileKind::ButtonBar,
        id,
    };
    let default_changed = Event::ProfileDefaultChanged {
        kind: ProfileKind::ButtonBar,
    };
    let mut seen = Vec::new();
    while let Ok(event) = events.try_recv() {
        seen.push(event);
    }
    assert_eq!(
        seen,
        [
            changed.clone(),
            default_changed.clone(),
            changed,
            default_changed
        ],
        "create, set default, delete, then the default it cleared"
    );
}

#[tokio::test]
async fn get_default_reads_the_default_bar() {
    let f = fixture();
    let get = || f.call("profiles.get_default", json!({ "kind": "button_bar" }));
    let first = f.create("button_bar", bar("First")).await.expect("first");

    assert_eq!(get().await.expect("none yet"), Value::Null);

    f.call(
        "profiles.set_default",
        json!({ "kind": "button_bar", "id": first["id"] }),
    )
    .await
    .expect("set");
    assert_eq!(
        get().await.expect("default"),
        json!({ "id": first["id"], "name": "First" })
    );

    f.call("profiles.set_default", json!({ "kind": "button_bar" }))
        .await
        .expect("clear");
    assert_eq!(get().await.expect("cleared"), Value::Null);
}

#[tokio::test]
async fn get_default_reads_none_once_the_default_profile_is_gone() {
    let f = fixture();
    let get = || f.call("profiles.get_default", json!({ "kind": "button_bar" }));
    let profile = f.create("button_bar", bar("Gone")).await.expect("create");
    f.call(
        "profiles.set_default",
        json!({ "kind": "button_bar", "id": profile["id"] }),
    )
    .await
    .expect("set");
    f.call(
        "profiles.delete",
        json!({ "kind": "button_bar", "id": profile["id"] }),
    )
    .await
    .expect("delete");
    assert_eq!(get().await.expect("after delete"), Value::Null);

    // A default whose file vanished behind the API's back reads as none as well.
    let other = f.create("button_bar", bar("Other")).await.expect("create");
    f.call(
        "profiles.set_default",
        json!({ "kind": "button_bar", "id": other["id"] }),
    )
    .await
    .expect("set");
    let store = TypedStore::<ButtonBar>::open(f.dir.path(), 1).expect("store");
    let id: Uuid = other["id"].as_str().expect("id").parse().expect("uuid");
    store
        .delete(transitus_core::model::ButtonBarId(id))
        .expect("remove file");
    assert_eq!(get().await.expect("dangling"), Value::Null);
}

#[tokio::test]
async fn create_fills_in_the_id_and_schema_version_when_they_are_left_out() {
    let f = fixture();
    let mut bare = keepalive("Bare");
    let object = bare.as_object_mut().expect("object");
    object.remove("id");
    object.remove("schema_version");

    let created = f.create("keepalive", bare).await.expect("create");

    let id: Uuid = created["id"].as_str().expect("id").parse().expect("uuid");
    assert!(!id.is_nil());
    assert_eq!(created["schema_version"], KeepaliveProfile::SCHEMA_VERSION);
    let stored = f
        .call("profiles.get", json!({ "kind": "keepalive", "id": id }))
        .await
        .expect("get");
    assert_eq!(stored, created);
}

#[tokio::test]
async fn create_still_accepts_and_ignores_a_sent_id_and_schema_version() {
    let f = fixture();
    let mut sent = keepalive("Old form");
    sent["id"] = json!("00000000-0000-0000-0000-000000000000");
    sent["schema_version"] = json!(1);

    let created = f.create("keepalive", sent).await.expect("create");

    assert_ne!(created["id"], "00000000-0000-0000-0000-000000000000");
    assert_eq!(created["schema_version"], KeepaliveProfile::SCHEMA_VERSION);
}

#[tokio::test]
async fn create_without_a_name_is_still_refused() {
    let f = fixture();
    let mut nameless = keepalive("x");
    let object = nameless.as_object_mut().expect("object");
    object.remove("id");
    object.remove("schema_version");
    object.remove("name");

    let err = f
        .create("keepalive", nameless)
        .await
        .expect_err("a profile needs a name");

    assert_eq!(err.kind, ErrorKind::InvalidRequest);
}

#[tokio::test]
async fn update_still_requires_a_full_profile() {
    let f = fixture();
    let created = f
        .create("keepalive", keepalive("Whole"))
        .await
        .expect("create");
    let mut bare = keepalive("Whole");
    bare.as_object_mut().expect("object").remove("id");

    let err = f
        .call(
            "profiles.update",
            json!({ "kind": "keepalive", "id": created["id"], "profile": bare }),
        )
        .await
        .expect_err("update keeps its full shape");

    assert_eq!(err.kind, ErrorKind::InvalidRequest);
}

#[tokio::test]
async fn built_in_highlight_profiles_are_listed_and_read_only() {
    let f = fixture();
    let builtin = transitus_core::profiles::builtin::all()[0].profile.clone();
    let id = builtin.id.0.to_string();
    f.create(
        "highlight",
        tagged("highlight", &HighlightProfile::blank("Mine".to_owned())),
    )
    .await
    .expect("create");

    let names: Vec<String> = f
        .summaries("highlight")
        .await
        .iter()
        .map(|entry| entry["name"].as_str().expect("name").to_owned())
        .collect();
    assert!(names.contains(&builtin.name));
    assert!(names.contains(&"Mine".to_owned()));
    for kind in ["color", "ssh_config", "button_bar"] {
        assert!(f.names(kind).await.is_empty(), "{kind}");
    }

    let got = f
        .call("profiles.get", json!({ "kind": "highlight", "id": id }))
        .await
        .expect("get");
    assert_eq!(got["name"], json!(builtin.name));

    let update = f
        .call(
            "profiles.update",
            json!({ "kind": "highlight", "id": id, "profile": tagged("highlight", &builtin) }),
        )
        .await
        .expect_err("update");
    assert_eq!(update.kind, ErrorKind::InvalidRequest);
    assert!(update.message.contains("built-in"), "{}", update.message);
    let delete = f
        .call("profiles.delete", json!({ "kind": "highlight", "id": id }))
        .await
        .expect_err("delete");
    assert_eq!(delete.kind, ErrorKind::InvalidRequest);
    assert!(delete.message.contains("built-in"), "{}", delete.message);
}

#[tokio::test]
async fn creating_a_highlight_profile_with_a_built_in_id_makes_a_new_profile() {
    let f = fixture();
    let builtin = transitus_core::profiles::builtin::all()[0].profile.clone();
    let mut sent = tagged("highlight", &HighlightProfile::blank("Copy".to_owned()));
    sent["id"] = json!(builtin.id.0.to_string());

    let created = f.create("highlight", sent).await.expect("create");

    assert_ne!(created["id"], json!(builtin.id.0.to_string()));
    let kept = f
        .call(
            "profiles.get",
            json!({ "kind": "highlight", "id": builtin.id.0.to_string() }),
        )
        .await
        .expect("get");
    assert_eq!(
        kept["name"],
        json!(builtin.name),
        "the built-in is untouched"
    );
}

#[tokio::test]
async fn key_mapping_profiles_list_their_built_ins_and_round_trip_custom_ones() {
    let f = fixture();
    let listed = f.summaries("key_mapping").await;
    let built_in: Vec<&str> = listed
        .iter()
        .filter(|entry| entry["builtin"] == json!(true))
        .map(|entry| entry["name"].as_str().expect("name"))
        .collect();
    assert!(built_in.contains(&"Default") && built_in.contains(&"Network Gear"));

    let mapping = json!({
        "kind": "key_mapping",
        "name": "Console",
        "bindings": [
            { "chord": "Backspace", "action": { "send": "{key:ctrl-h}" } },
            { "chord": "Ctrl+Left", "action": "ignore" }
        ],
    });
    let created = f.create("key_mapping", mapping).await.expect("create");
    assert_eq!(created["bindings"][1]["action"], json!("ignore"));
    let id = created["id"].clone();
    let read = f
        .call("profiles.get", json!({ "kind": "key_mapping", "id": id }))
        .await
        .expect("get");
    assert_eq!(read, created);
    assert_eq!(f.names("key_mapping").await, ["Console"]);

    let twice = json!({
        "kind": "key_mapping",
        "name": "Twice",
        "bindings": [
            { "chord": "F5", "action": "ignore" },
            { "chord": "F5", "action": { "send": "x" } }
        ],
    });
    let err = f
        .create("key_mapping", twice)
        .await
        .expect_err("duplicate chord");
    assert_eq!(err.kind, ErrorKind::InvalidRequest, "{err}");
}
