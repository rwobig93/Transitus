use super::*;
use crate::api::model::{VaultMatch, VaultMatchReason};

fn host(known: &[(&str, CredentialRef)]) -> Fixture {
    fixture_with(
        LockedFields::default(),
        FakeHost {
            labels: known
                .iter()
                .map(|(label, id)| ((*label).to_owned(), *id))
                .collect(),
            ..FakeHost::default()
        },
    )
}

#[tokio::test]
async fn each_label_gets_an_id_or_a_reason_in_the_order_asked() {
    let id = CredentialRef::random();
    let f = host(&[("netops-ro", id)]);

    let found = f
        .call("vault.find", json!({ "labels": ["  netops-ro ", "other"] }))
        .await
        .expect("find");

    assert_eq!(
        found,
        json!({ "matches": [
            { "label": "netops-ro", "id": id.0.to_string() },
            { "label": "other", "id": null, "reason": "missing" },
        ] })
    );
    assert_eq!(
        *f.host.label_lookups.lock().expect("lock"),
        [vec!["netops-ro".to_owned(), "other".to_owned()]]
    );
}

#[tokio::test]
async fn a_host_without_a_vault_leaves_every_label_unavailable() {
    let f = fixture_with(
        LockedFields::default(),
        FakeHost {
            no_vault: true,
            ..FakeHost::default()
        },
    );

    let found = f
        .call("vault.find", json!({ "labels": ["a", "b"] }))
        .await
        .expect("find");

    let matches: Vec<VaultMatch> =
        serde_json::from_value(found["matches"].clone()).expect("matches");
    assert_eq!(
        matches,
        [
            VaultMatch::unmatched("a".into(), VaultMatchReason::Unavailable),
            VaultMatch::unmatched("b".into(), VaultMatchReason::Unavailable),
        ]
    );
}

#[tokio::test]
async fn labels_that_break_the_entry_label_rules_are_refused_before_the_host() {
    let f = host(&[]);
    let too_many: Vec<String> = (0..257).map(|n| format!("label-{n}")).collect();
    let refused = [
        json!({ "labels": [] }),
        json!({ "labels": too_many }),
        json!({ "labels": ["fine", "   "] }),
        json!({ "labels": ["x".repeat(129)] }),
        json!({ "labels": ["two\nlines"] }),
    ];

    for params in refused {
        let error = f
            .call("vault.find", params.clone())
            .await
            .expect_err("refused");
        assert_eq!(error.kind, ErrorKind::InvalidRequest, "{params}");
    }

    assert!(f.host.label_lookups.lock().expect("lock").is_empty());
}

#[tokio::test]
async fn the_longest_allowed_request_goes_through() {
    let f = host(&[]);
    let most: Vec<String> = (0..256).map(|n| format!("label-{n}")).collect();

    let found = f
        .call("vault.find", json!({ "labels": most }))
        .await
        .expect("find");

    assert_eq!(found["matches"].as_array().map(Vec::len), Some(256));
}
