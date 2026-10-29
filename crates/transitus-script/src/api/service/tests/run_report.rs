use transitus_core::logging::Secret;

use super::*;
use crate::api::host::RunKey;
use crate::api::report::{ResultRow, ResultStatus, RunProgress};
use crate::api::ui::{SecretHandle, SecretValue};
use crate::api::{TabAccess, TabTargets};

fn run() -> CallOrigin {
    CallOrigin::new("report.lua", true).with_run(RunKey::generate())
}

impl Fixture {
    async fn report(
        &self,
        origin: &CallOrigin,
        method: &str,
        params: Value,
    ) -> Result<Value, ApiError> {
        let request = Request::from_json(method, params)?;
        self.api.call_as(request, origin, &CancelToken::new()).await
    }

    fn updates(&self) -> Vec<(RunKey, RunUpdate)> {
        self.host.run_updates.lock().expect("lock").clone()
    }
}

#[tokio::test]
async fn a_run_reaches_the_host_once_with_the_cleaned_progress() {
    let f = fixture();
    let origin = run();

    let answer = f
        .report(
            &origin,
            "run.set_progress",
            json!({ "fraction": 0.5, "message": "step\n2\u{7}" }),
        )
        .await
        .expect("accepted");

    assert_eq!(answer, Value::Null);
    assert_eq!(
        f.updates(),
        [(
            origin.run().expect("run").clone(),
            RunUpdate::Progress(RunProgress {
                fraction: Some(0.5),
                message: Some("step2".into()),
            })
        )]
    );
}

#[tokio::test]
async fn a_result_reaches_the_host_validated() {
    let f = fixture();
    let origin = run();

    f.report(
        &origin,
        "run.set_result",
        json!({
            "status": "warning",
            "summary": "two found",
            "rows": [{ "label": "a", "value": "1" }],
            "sections": [{ "title": "t", "text": "x\ny", "monospace": true }],
        }),
    )
    .await
    .expect("accepted");

    let updates = f.updates();
    let [(_, RunUpdate::Result(result))] = updates.as_slice() else {
        panic!("one result expected: {updates:?}");
    };
    assert_eq!(result.status, Some(ResultStatus::Warning));
    assert_eq!(result.summary.as_deref(), Some("two found"));
    assert_eq!(
        result.rows,
        [ResultRow {
            label: "a".into(),
            value: "1".into()
        }]
    );
    assert_eq!(result.sections[0].text.as_deref(), Some("x\ny"));
    assert!(result.sections[0].monospace);
}

#[tokio::test]
async fn a_caller_that_is_not_a_run_is_accepted_and_the_host_sees_nothing() {
    let f = fixture();

    for (method, params) in [
        ("run.set_progress", json!({ "fraction": 0.1 })),
        ("run.set_result", json!({ "summary": "x" })),
    ] {
        let answer = f
            .report(&CallOrigin::anonymous(), method, params)
            .await
            .expect(method);
        assert_eq!(answer, Value::Null, "{method}");
    }

    assert!(f.updates().is_empty());
}

#[tokio::test]
async fn a_bad_report_is_refused_and_never_reaches_the_host() {
    let f = fixture();
    let origin = run();

    let progress = f
        .report(&origin, "run.set_progress", json!({ "fraction": 1.5 }))
        .await;
    let result = f
        .report(
            &origin,
            "run.set_result",
            json!({ "summary": "x".repeat(4001) }),
        )
        .await;
    let anonymous = f
        .report(
            &CallOrigin::anonymous(),
            "run.set_progress",
            json!({ "fraction": 1.5 }),
        )
        .await;

    for refused in [progress, result, anonymous] {
        assert_eq!(
            refused.expect_err("refused").kind,
            ErrorKind::InvalidRequest
        );
    }
    assert!(f.updates().is_empty());
}

#[tokio::test]
async fn an_unattended_run_and_runs_of_any_binding_may_report() {
    let f = fixture();
    let unattended = CallOrigin::new("night.lua", false).with_run(RunKey::generate());
    let unbound = run().with_tab_access(TabAccess::Unbound);
    let bound = run().with_tab_access(TabAccess::Bound(TabId(9)));

    for origin in [&unattended, &unbound, &bound] {
        f.report(origin, "run.set_progress", json!({ "message": "go" }))
            .await
            .expect("accepted");
        f.report(origin, "run.set_result", json!({ "summary": "done" }))
            .await
            .expect("accepted");
    }

    assert_eq!(f.updates().len(), 6);
}

#[tokio::test]
async fn the_methods_name_no_tab_and_need_no_scope() {
    for (method, params) in [
        ("run.set_progress", json!({})),
        ("run.set_result", json!({})),
    ] {
        let request = Request::from_json(method, params).expect(method);

        assert_eq!(request.tab_targets(), TabTargets::None, "{method}");
        assert_eq!(crate::rpc::Scope::required_for(&request), None, "{method}");
    }
}

#[tokio::test]
async fn a_handle_and_the_secrets_typed_for_the_run_are_masked_in_every_text() {
    let f = fixture();
    let (mine, other) = (run(), run());
    for (origin, typed) in [(&mine, "hunter2-typed"), (&other, "elsewhere-typed")] {
        f.api
            .secrets()
            .keep(
                origin.run().expect("run"),
                vec![SecretValue::new(Secret::new(typed.to_owned()))],
            )
            .expect("kept");
    }
    let handle = SecretHandle::from_bytes([7; 16]);
    let id = handle.expose_id();

    f.report(
        &mine,
        "run.set_result",
        json!({
            "summary": format!("pw hunter2-typed and {id}"),
            "rows": [{ "label": "hunter2-typed", "value": format!("{id} elsewhere-typed") }],
            "sections": [{
                "title": id,
                "text": "hunter2-typed",
                "rows": [{ "label": "l", "value": "hunter2-typed" }],
            }],
        }),
    )
    .await
    .expect("accepted");
    f.report(
        &mine,
        "run.set_progress",
        json!({ "message": format!("hunter2-typed {id}") }),
    )
    .await
    .expect("accepted");

    let updates = f.updates();
    let shown = format!("{updates:?}");
    assert!(!shown.contains("hunter2-typed"), "{shown}");
    assert!(!shown.contains(id), "{shown}");
    let RunUpdate::Result(result) = &updates[0].1 else {
        panic!("a result first: {shown}");
    };
    assert_eq!(result.summary.as_deref(), Some("pw <secret> and <secret>"));
    assert_eq!(result.rows[0].value, "<secret> elsewhere-typed");
    let RunUpdate::Progress(RunProgress { message, .. }) = &updates[1].1 else {
        panic!("progress second: {shown}");
    };
    assert_eq!(message.as_deref(), Some("<secret> <secret>"));
}

#[tokio::test]
async fn a_cancelled_call_does_not_report() {
    let f = fixture();
    let cancel = CancelToken::new();
    cancel.cancel();
    let request = Request::from_json("run.set_progress", json!({ "message": "x" })).expect("ok");

    let outcome = f.api.call_as(request, &run(), &cancel).await;

    assert_eq!(outcome.expect_err("cancelled").kind, ErrorKind::Cancelled);
    assert!(f.updates().is_empty());
}
