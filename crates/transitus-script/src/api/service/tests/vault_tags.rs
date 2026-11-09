use super::*;
use crate::api::host::RunKey;

fn host(entries: &[CredentialRef]) -> Fixture {
    fixture_with(
        LockedFields::default(),
        FakeHost {
            vault: entries.to_vec(),
            ..FakeHost::default()
        },
    )
}

fn tag_writes(f: &Fixture) -> Vec<(CredentialRef, Vec<String>)> {
    let writes = f.host.tag_writes.lock().expect("lock");
    writes
        .iter()
        .map(|(_, id, tags)| (*id, tags.clone()))
        .collect()
}

#[tokio::test]
async fn set_tags_stores_the_tags_as_the_editor_would_and_returns_only_the_id_and_tags() {
    let id = CredentialRef::random();
    let f = host(&[id]);
    let origin = CallOrigin::new("tagger.lua", false).with_run(RunKey::generate());
    let request = Request::from_json(
        "vault.set_tags",
        json!({ "id": id, "tags": [" lab ", "Core", "core", "lab"] }),
    )
    .expect("request");

    let set = f
        .api
        .call_as(request, &origin, &CancelToken::new())
        .await
        .expect("set");

    let stored = vec!["Core".to_owned(), "core".to_owned(), "lab".to_owned()];
    assert_eq!(set, json!({ "id": id.0.to_string(), "tags": stored }));
    assert_eq!(tag_writes(&f), [(id, stored.clone())]);
    assert_eq!(f.host.vault_tags.lock().expect("lock")[&id], stored);
    let writes = f.host.tag_writes.lock().expect("lock");
    assert_eq!(writes[0].0.label(), "tagger.lua");
    assert_eq!(writes[0].0.run(), origin.run());
}

#[tokio::test]
async fn clear_tags_removes_every_tag() {
    let id = CredentialRef::random();
    let f = host(&[id]);
    f.call("vault.set_tags", json!({ "id": id, "tags": ["core"] }))
        .await
        .expect("set");

    let cleared = f
        .call("vault.clear_tags", json!({ "id": id }))
        .await
        .expect("clear");

    assert_eq!(cleared, json!({ "id": id.0.to_string(), "tags": [] }));
    assert!(f.host.vault_tags.lock().expect("lock")[&id].is_empty());
}

#[tokio::test]
async fn the_answer_never_carries_a_secret_label_or_user_name() {
    let id = CredentialRef::random();
    let f = fixture_with(
        LockedFields::default(),
        FakeHost {
            vault: vec![id],
            usernames: HashMap::from([(id, "netops".to_owned())]),
            ..FakeHost::default()
        },
    );

    for (method, params) in [
        ("vault.set_tags", json!({ "id": id, "tags": ["core"] })),
        ("vault.clear_tags", json!({ "id": id })),
    ] {
        let answer = f.call(method, params).await.expect(method);

        let keys: Vec<&String> = answer.as_object().expect("object").keys().collect();
        assert_eq!(keys, ["id", "tags"], "{method}");
        let text = answer.to_string();
        assert!(
            !text.contains("hunter2") && !text.contains("netops"),
            "{text}"
        );
    }
    assert_eq!(f.host.secret_reads.load(Ordering::SeqCst), 0);
    assert!(f.host.name_lookups.lock().expect("lock").is_empty());
}

#[tokio::test]
async fn tags_the_session_editor_refuses_never_reach_the_host() {
    let id = CredentialRef::random();
    let f = host(&[id]);
    let too_many: Vec<String> = (0..=domain::Tags::MAX_COUNT)
        .map(|n| format!("t{n}"))
        .collect();
    let refused = [
        json!([]),
        json!([""]),
        json!(["   "]),
        json!(["a,b"]),
        json!(["line\nbreak"]),
        json!(["x".repeat(domain::Tags::MAX_CHARS + 1)]),
        json!(too_many),
    ];

    for tags in refused {
        let err = f
            .call("vault.set_tags", json!({ "id": id, "tags": tags }))
            .await
            .expect_err("refused");

        assert_eq!(err.kind, ErrorKind::InvalidRequest, "{tags}: {err}");
    }
    let unknown_field = f
        .call(
            "vault.set_tags",
            json!({ "id": id, "tags": ["a"], "password": "x" }),
        )
        .await
        .expect_err("unknown field");
    assert_eq!(unknown_field.kind, ErrorKind::InvalidRequest);
    assert!(tag_writes(&f).is_empty());
}

#[tokio::test]
async fn the_most_tags_with_repeats_are_accepted() {
    let id = CredentialRef::random();
    let f = host(&[id]);
    let mut tags: Vec<String> = (0..domain::Tags::MAX_COUNT)
        .map(|n| format!("t{n:02}"))
        .collect();
    tags.push("t00".into());

    let set = f
        .call("vault.set_tags", json!({ "id": id, "tags": tags }))
        .await
        .expect("set");

    assert_eq!(
        set["tags"].as_array().expect("tags").len(),
        domain::Tags::MAX_COUNT
    );
}

#[tokio::test]
async fn a_locked_vault_is_unavailable_and_nothing_changes() {
    let id = CredentialRef::random();
    let f = fixture_with(
        LockedFields::default(),
        FakeHost {
            vault: vec![id],
            vault_locked: true,
            ..FakeHost::default()
        },
    );

    for (method, params) in [
        ("vault.set_tags", json!({ "id": id, "tags": ["core"] })),
        ("vault.clear_tags", json!({ "id": id })),
    ] {
        let err = f.call(method, params).await.expect_err(method);

        assert_eq!(err.kind, ErrorKind::Unavailable, "{method}: {err}");
        assert!(err.message.contains("locked"), "{err}");
    }
    assert!(f.host.vault_tags.lock().expect("lock").is_empty());
}

#[tokio::test]
async fn an_id_no_entry_has_is_not_found() {
    let f = host(&[CredentialRef::random()]);

    let err = f
        .call(
            "vault.set_tags",
            json!({ "id": CredentialRef::random(), "tags": ["core"] }),
        )
        .await
        .expect_err("unknown id");

    assert_eq!(err.kind, ErrorKind::NotFound, "{err}");
}
