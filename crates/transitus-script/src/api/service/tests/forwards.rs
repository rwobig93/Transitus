use super::*;
use crate::api::{ForwardInfo, ForwardType, TabAccess};

/// The forward the fake host answers with.
pub(super) fn info(id: u64, port: u16) -> ForwardInfo {
    ForwardInfo {
        id,
        kind: ForwardType::Local,
        listen: "127.0.0.1".into(),
        port,
        destination: Some("db:5432".into()),
    }
}

fn open(host: FakeHost) -> Fixture {
    fixture_with(
        LockedFields::default(),
        FakeHost {
            open: vec![TabId(1), TabId(2)],
            ..host
        },
    )
}

fn bound(tab: u64) -> CallOrigin {
    CallOrigin::new("tunnel.lua", true).with_tab_access(TabAccess::Bound(TabId(tab)))
}

fn local(bind_addr: &str) -> Value {
    json!({
        "kind": "local",
        "bind_addr": bind_addr,
        "remote_host": "db",
        "remote_port": 5432,
    })
}

fn calls(f: &Fixture) -> Vec<(&'static str, TabId)> {
    f.host.forward_calls.lock().expect("lock").clone()
}

#[tokio::test]
async fn a_script_adds_lists_and_removes_forwards_on_its_own_tab() {
    let f = open(FakeHost::default());
    let origin = bound(1);

    let added = f
        .call_with(
            &origin,
            "tabs.add_forward",
            json!({ "tab": 1, "forward": local("127.0.0.1") }),
        )
        .await
        .expect("added");
    assert_eq!(added["id"], 2);
    assert_eq!(added["port"], 9090);
    assert_eq!(added["kind"], "local");
    assert_eq!(added["destination"], "db:5432");

    let listed = f
        .call_with(&origin, "tabs.forwards", json!({ "tab": 1 }))
        .await
        .expect("listed");
    assert_eq!(listed[0]["id"], 1);

    f.call_with(&origin, "tabs.remove_forward", json!({ "tab": 1, "id": 2 }))
        .await
        .expect("removed");
    assert_eq!(
        calls(&f),
        [
            ("add_forward", TabId(1)),
            ("forwards", TabId(1)),
            ("remove_forward", TabId(1)),
        ]
    );
}

#[tokio::test]
async fn another_tab_needs_the_any_tab_modifier() {
    let f = open(FakeHost::default());

    for (method, params) in [
        ("tabs.forwards", json!({ "tab": 2 })),
        (
            "tabs.add_forward",
            json!({ "tab": 2, "forward": local("127.0.0.1") }),
        ),
        ("tabs.remove_forward", json!({ "tab": 2, "id": 1 })),
    ] {
        let err = f
            .call_with(&bound(1), method, params.clone())
            .await
            .expect_err(method);
        assert_eq!(err.kind, ErrorKind::TabOutOfScope, "{method}");
    }
    assert!(calls(&f).is_empty(), "the host was never asked");

    let any = CallOrigin::new("tunnel.lua", true).with_tab_access(TabAccess::Any);
    f.call_with(&any, "tabs.forwards", json!({ "tab": 2 }))
        .await
        .expect("any tab");
}

#[tokio::test]
async fn a_held_tab_refuses_changes_but_not_the_listing() {
    let f = open(FakeHost::default());
    let holder = RunKey::generate();
    f.host.holders.lock().expect("lock").insert(
        TabId(1),
        TabHolder {
            run: holder,
            label: "nightly.lua".into(),
        },
    );
    let other = CallOrigin::new("tunnel.lua", false)
        .with_run(RunKey::generate())
        .with_tab_access(TabAccess::Any);

    for (method, params) in [
        (
            "tabs.add_forward",
            json!({ "tab": 1, "forward": local("127.0.0.1") }),
        ),
        ("tabs.remove_forward", json!({ "tab": 1, "id": 1 })),
    ] {
        let err = f.call_with(&other, method, params).await.expect_err(method);
        assert_eq!(err.kind, ErrorKind::TabBusy, "{method}");
    }
    assert!(calls(&f).is_empty(), "the host was never asked");

    f.call_with(&other, "tabs.forwards", json!({ "tab": 1 }))
        .await
        .expect("reads are not held");
}

#[tokio::test]
async fn a_forward_that_cannot_be_used_is_refused_before_the_host_hears_of_it() {
    let f = open(FakeHost::default());

    let not_an_address = f
        .call_with(
            &bound(1),
            "tabs.add_forward",
            json!({ "tab": 1, "forward": local("localhost") }),
        )
        .await
        .expect_err("bind address");
    let no_destination = f
        .call_with(
            &bound(1),
            "tabs.add_forward",
            json!({ "tab": 1, "forward": { "kind": "local", "remote_host": "db", "remote_port": 0 } }),
        )
        .await
        .expect_err("destination port");

    assert_eq!(not_an_address.kind, ErrorKind::InvalidRequest);
    assert_eq!(no_destination.kind, ErrorKind::InvalidRequest);
    assert!(calls(&f).is_empty());
}

#[tokio::test]
async fn the_policy_refusal_of_the_host_reaches_the_script_unchanged() {
    let f = open(FakeHost {
        forward_refusal: Some((
            ErrorKind::PermissionDenied,
            "binding 0.0.0.0 is beyond loopback, which policy forbids".into(),
        )),
        ..FakeHost::default()
    });

    let err = f
        .call_with(
            &bound(1),
            "tabs.add_forward",
            json!({
                "tab": 1,
                "forward": { "kind": "local", "bind_addr": "0.0.0.0", "remote_host": "db",
                             "remote_port": 5432, "allow_non_loopback_bind": true },
            }),
        )
        .await
        .expect_err("refused");

    assert_eq!(err.kind, ErrorKind::PermissionDenied);
    assert!(err.message.contains("which policy forbids"), "{err}");
}
