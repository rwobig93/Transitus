use super::*;
use crate::api::TabAccess;

fn open(tabs: &[u64]) -> Fixture {
    fixture_with(
        LockedFields::default(),
        FakeHost {
            open: tabs.iter().copied().map(TabId).collect(),
            ui_answer: Some(UiAnswer::Confirm(true)),
            ..FakeHost::default()
        },
    )
}

fn bound(tab: u64) -> CallOrigin {
    CallOrigin::new("deploy.lua", true).with_tab_access(TabAccess::Bound(TabId(tab)))
}

fn unbound() -> CallOrigin {
    CallOrigin::new("nightly.lua", false).with_tab_access(TabAccess::Unbound)
}

impl Fixture {
    async fn call_from(
        &self,
        origin: &CallOrigin,
        method: &str,
        params: Value,
    ) -> Result<Value, ApiError> {
        let request = Request::from_json(method, params)?;
        self.api.call_as(request, origin, &CancelToken::new()).await
    }

    fn sent_to(&self) -> Vec<TabId> {
        let sent = self.host.sent.lock().expect("lock");
        sent.iter().map(|(tab, _)| *tab).collect()
    }
}

fn kind(result: Result<Value, ApiError>) -> ErrorKind {
    result.expect_err("refused").kind
}

#[tokio::test]
async fn a_bound_call_reaches_its_own_tab_and_no_other() {
    let f = open(&[1, 2]);
    let send = |tab: u64| json!({ "tab": tab, "text": "x" });

    f.call_from(&bound(1), "tabs.send_text", send(1))
        .await
        .expect("its tab");
    let other = f.call_from(&bound(1), "tabs.send_text", send(2)).await;
    let read = f
        .call_from(&bound(1), "tabs.read_screen", json!({ "tab": 2 }))
        .await;
    let listed = f
        .call_from(&bound(1), "tabs.list", Value::Null)
        .await
        .expect("tabs.list");

    let other = other.expect_err("another tab");
    assert_eq!(other.kind, ErrorKind::TabOutOfScope);
    assert!(other.message.contains("tab 1"), "{other}");
    assert!(other.message.contains("tab 2"), "{other}");
    assert!(other.message.contains("tabs:any"), "{other}");
    assert_eq!(kind(read), ErrorKind::TabOutOfScope);
    assert_eq!(listed.as_array().map(Vec::len), Some(2), "{listed}");
    assert_eq!(f.sent_to(), [TabId(1)]);
}

#[tokio::test]
async fn a_bound_broadcast_must_name_only_its_own_tab() {
    let f = open(&[1, 2]);
    let broadcast = |target: Value| json!({ "target": target, "text": "x" });

    f.call_from(
        &bound(1),
        "broadcast.send",
        broadcast(json!({ "kind": "tabs", "tabs": [1, 1] })),
    )
    .await
    .expect("its own tab");
    let mixed = f
        .call_from(
            &bound(1),
            "broadcast.send",
            broadcast(json!({ "kind": "tabs", "tabs": [1, 2] })),
        )
        .await;
    for target in [
        json!({ "kind": "current_tab" }),
        json!({ "kind": "all_tabs_in_window" }),
        json!({ "kind": "all_tiles_in_view" }),
        json!({ "kind": "group", "group": uuid::Uuid::new_v4() }),
    ] {
        let result = f
            .call_from(&bound(1), "broadcast.send", broadcast(target.clone()))
            .await;
        assert_eq!(kind(result), ErrorKind::TabOutOfScope, "{target}");
    }

    assert_eq!(kind(mixed), ErrorKind::TabOutOfScope);
    assert_eq!(f.host.broadcasts.lock().expect("lock").len(), 1);
}

#[tokio::test]
async fn an_unbound_run_reaches_no_tab_but_still_the_store_and_its_questions() {
    let f = open(&[1]);

    let send = f
        .call_from(
            &unbound(),
            "tabs.send_text",
            json!({ "tab": 1, "text": "x" }),
        )
        .await;
    let listed = f.call_from(&unbound(), "sessions.list", Value::Null).await;
    let tabs = f.call_from(&unbound(), "tabs.list", Value::Null).await;
    let asked = f
        .call_from(&unbound(), "ui.confirm", json!({ "default": true }))
        .await;

    let send = send.expect_err("no tab");
    assert_eq!(send.kind, ErrorKind::TabNotBound);
    assert!(send.message.contains("--tab"), "{send}");
    assert!(send.message.contains("tabs:any"), "{send}");
    assert_eq!(listed.expect("sessions.list"), json!([]));
    assert!(tabs.is_ok());
    assert_eq!(asked.expect("default"), json!({ "confirmed": true }));
    assert!(f.sent_to().is_empty());
}

#[tokio::test]
async fn a_bound_runs_question_opens_in_its_tab_unless_it_names_another() {
    let f = open(&[1, 2]);

    f.call_from(&bound(1), "ui.confirm", json!({ "title": "Go?" }))
        .await
        .expect("asked");
    let elsewhere = f
        .call_from(&bound(1), "ui.confirm", json!({ "tab": 2 }))
        .await;
    f.call_from(&CallOrigin::anonymous(), "ui.confirm", json!({}))
        .await
        .expect("anonymous");

    assert_eq!(kind(elsewhere), ErrorKind::TabOutOfScope);
    let asked: Vec<Option<TabId>> = f
        .host
        .prompts
        .lock()
        .expect("lock")
        .iter()
        .map(|(_, prompt)| prompt.tab())
        .collect();
    assert_eq!(asked, [Some(TabId(1)), None]);
}

#[tokio::test]
async fn a_call_after_the_bound_tab_closed_is_tab_gone() {
    let closed = open(&[2]);
    let still_open = open(&[1]);
    let missing_session = json!({ "id": uuid::Uuid::new_v4() });

    let gone = closed
        .call_from(&bound(1), "tabs.read_screen", json!({ "tab": 1 }))
        .await;
    let store = closed
        .call_from(&bound(1), "sessions.get", missing_session)
        .await;
    let read = still_open
        .call_from(&bound(1), "tabs.read_screen", json!({ "tab": 1 }))
        .await;

    let gone = gone.expect_err("closed");
    assert_eq!(gone.kind, ErrorKind::TabGone);
    assert!(gone.message.contains("tab 1"), "{gone}");
    assert!(gone.message.contains("has not connected yet"), "{gone}");
    assert_eq!(kind(store), ErrorKind::NotFound, "not about a tab");
    assert!(read.is_ok());
}

#[tokio::test]
async fn an_owner_or_a_run_with_tabs_any_reaches_every_tab() {
    let f = open(&[1, 2]);
    let any = CallOrigin::new("fleet.lua", false).with_tab_access(TabAccess::for_run(true, None));

    for origin in [CallOrigin::anonymous(), any] {
        f.call_from(&origin, "tabs.send_text", json!({ "tab": 2, "text": "x" }))
            .await
            .expect("any tab");
        f.call_from(
            &origin,
            "broadcast.send",
            json!({ "target": { "kind": "current_tab" }, "text": "x" }),
        )
        .await
        .expect("open-ended target");
    }

    assert_eq!(f.sent_to(), [TabId(2), TabId(2)]);
}

#[tokio::test]
async fn a_run_learns_its_own_binding_from_run_info() {
    let f = open(&[1, 2]);
    let any = CallOrigin::new("fleet.lua", false)
        .with_tab_access(TabAccess::for_run(true, Some(TabId(1))));
    let info = |origin: CallOrigin| {
        let f = &f;
        async move {
            f.call_from(&origin, "run.info", Value::Null)
                .await
                .expect("run.info")
        }
    };

    assert_eq!(
        info(bound(2)).await,
        json!({ "tab": 2, "any_tab": false, "attended": true, "label": "deploy.lua" })
    );
    assert_eq!(
        info(unbound()).await,
        json!({ "tab": null, "any_tab": false, "attended": false, "label": "nightly.lua" })
    );
    assert_eq!(
        info(any).await,
        json!({ "tab": null, "any_tab": true, "attended": false, "label": "fleet.lua" })
    );
    assert_eq!(
        info(CallOrigin::anonymous()).await,
        json!({ "tab": null, "any_tab": true, "attended": true, "label": null })
    );
}

#[tokio::test]
async fn run_info_needs_no_tab_even_for_an_unbound_run() {
    let f = open(&[]);

    let info = f.call_from(&unbound(), "run.info", Value::Null).await;

    assert!(info.is_ok(), "{info:?}");
}
