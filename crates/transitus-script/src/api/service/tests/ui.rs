use super::*;

fn answering(answer: Option<UiAnswer>) -> Fixture {
    fixture_with(
        LockedFields::default(),
        FakeHost {
            ui_answer: answer,
            ..FakeHost::default()
        },
    )
}

impl Fixture {
    async fn ask(
        &self,
        method: &str,
        params: Value,
        origin: &CallOrigin,
    ) -> Result<Value, ApiError> {
        let request = Request::from_json(method, params)?;
        self.api.call_as(request, origin, &CancelToken::new()).await
    }

    fn prompts(&self) -> Vec<(CallOrigin, UiPrompt)> {
        self.host.prompts.lock().expect("lock").clone()
    }
}

fn unattended() -> CallOrigin {
    CallOrigin::new("nightly.lua", false)
}

#[tokio::test]
async fn an_attended_prompt_reaches_the_host_and_returns_its_answer() {
    let f = answering(Some(UiAnswer::Select("prod".into())));
    let origin = CallOrigin::new("deploy.js", true);
    let params = json!({ "title": "Where?", "options": [{ "value": "lab" }, { "value": "prod" }], "default": "lab" });

    let answer = f.ask("ui.select", params.clone(), &origin).await;

    assert_eq!(
        answer.expect("answered"),
        json!({ "submitted": true, "value": "prod" })
    );
    let prompts = f.prompts();
    assert_eq!(prompts.len(), 1);
    assert_eq!(prompts[0].0, origin);
    assert_eq!(prompts[0].1.method(), "ui.select");
    assert_eq!(prompts[0].1.title(), Some("Where?"));
}

#[tokio::test]
async fn a_plain_call_is_an_anonymous_attended_caller() {
    let f = answering(Some(UiAnswer::Confirm(true)));

    let answer = f.call("ui.confirm", json!({ "default": false })).await;

    assert_eq!(answer.expect("answered"), json!({ "confirmed": true }));
    assert_eq!(f.prompts()[0].0, CallOrigin::anonymous());
}

#[tokio::test]
async fn an_unattended_prompt_never_reaches_the_host() {
    let f = answering(Some(UiAnswer::Confirm(true)));

    let with_default = f
        .ask("ui.confirm", json!({ "default": false }), &unattended())
        .await;
    let without = f.ask("ui.confirm", json!({}), &unattended()).await;
    let invalid = f
        .ask(
            "ui.select",
            json!({ "options": [{ "value": "a" }], "default": "b" }),
            &unattended(),
        )
        .await;

    assert_eq!(
        with_default.expect("default"),
        json!({ "confirmed": false })
    );
    let without = without.expect_err("no default");
    assert_eq!(without.kind, ErrorKind::Unavailable);
    assert_eq!(
        without.message,
        "this run is unattended (scheduler or --non-interactive): `ui.confirm` needs an answer; \
         pass a default or run it from the Scripts panel"
    );
    assert_eq!(
        invalid.expect_err("invalid").kind,
        ErrorKind::InvalidRequest
    );
    assert!(f.prompts().is_empty());
}

#[tokio::test]
async fn an_invalid_prompt_is_refused_before_the_host_sees_it() {
    let f = answering(Some(UiAnswer::Checklist(vec!["a".into()])));

    let err = f
        .call(
            "ui.checklist",
            json!({ "options": [{ "value": "a" }], "min": 2 }),
        )
        .await
        .expect_err("invalid");

    assert_eq!(err.kind, ErrorKind::InvalidRequest);
    assert!(f.prompts().is_empty());
}

#[tokio::test]
async fn an_answer_outside_the_prompt_is_not_passed_on() {
    let f = answering(Some(UiAnswer::Choose("rm -rf".into())));

    let err = f
        .call(
            "ui.choose",
            json!({ "buttons": [{ "value": "yes" }, { "value": "no" }] }),
        )
        .await
        .expect_err("not offered");

    assert_eq!(err.kind, ErrorKind::Unavailable);
    assert!(!err.message.contains("\"submitted\""), "{}", err.message);
}

#[tokio::test]
async fn cancelling_the_caller_withdraws_the_dialog() {
    let cancel = CancelToken::new();
    let f = fixture_with(
        LockedFields::default(),
        FakeHost {
            cancel_on_ask: Some(cancel.clone()),
            ..FakeHost::default()
        },
    );
    let request = Request::from_json("ui.input", json!({ "label": "Name" })).expect("request");

    let err = f
        .api
        .call_as(request, &CallOrigin::anonymous(), &cancel)
        .await
        .expect_err("cancelled");

    assert_eq!(err.kind, ErrorKind::Cancelled);
    assert_eq!(f.prompts().len(), 1);
    assert_eq!(f.host.withdrawn.load(Ordering::SeqCst), 1);
}

#[tokio::test(start_paused = true)]
async fn an_unanswered_prompt_times_out_after_its_timeout_ms() {
    let f = answering(None);

    let err = f
        .call(
            "ui.form",
            json!({ "fields": [{ "name": "a", "type": "string" }], "timeout_ms": 1500 }),
        )
        .await
        .expect_err("timeout");

    assert_eq!(err.kind, ErrorKind::Timeout);
    assert_eq!(err.message, "no answer within 1500 ms");
    assert_eq!(f.host.withdrawn.load(Ordering::SeqCst), 1);
}

#[tokio::test]
async fn the_api_reports_version_1_4() {
    let f = fixture();

    let version = f.call("api.version", Value::Null).await.expect("version");

    assert_eq!(version, json!({ "major": 1, "minor": 4 }));
}
