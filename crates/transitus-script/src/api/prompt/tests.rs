use serde_json::json;

use super::*;
use crate::api::request::Request;

/// The prompt a `ui.*` request with these params becomes.
fn prompt(method: &str, params: Value) -> UiPrompt {
    match Request::from_json(method, params).expect("parses") {
        Request::Confirm(p) => UiPrompt::Confirm(p),
        Request::Select(p) => UiPrompt::Select(p),
        Request::Choose(p) => UiPrompt::Choose(p),
        Request::Checklist(p) => UiPrompt::Checklist(p),
        Request::Input(p) => UiPrompt::Input(p),
        Request::Form(p) => UiPrompt::Form(p),
        other => panic!("not a prompt: {other:?}"),
    }
}

fn invalid(method: &str, params: Value) -> String {
    let err = prompt(method, params.clone())
        .validate()
        .expect_err(&params.to_string());
    assert_eq!(err.kind, ErrorKind::InvalidRequest, "{params}: {err}");
    err.message
}

fn unattended_error(prompt: &UiPrompt) -> String {
    let err = prompt.unattended_answer().expect_err("no default");
    assert_eq!(err.kind, ErrorKind::Unavailable, "{err}");
    err.message
}

fn options(values: &[&str]) -> Value {
    Value::Array(values.iter().map(|v| json!({ "value": v })).collect())
}

#[test]
fn the_common_fields_are_bounded() {
    let long_title = "t".repeat(MAX_TITLE + 1);
    let long_message = "m".repeat(MAX_MESSAGE + 1);

    assert!(invalid("ui.confirm", json!({ "title": long_title })).contains("title"));
    assert!(invalid("ui.confirm", json!({ "message": long_message })).contains("message"));
    assert!(invalid("ui.confirm", json!({ "timeout_ms": 0 })).contains("timeout_ms"));
    assert!(
        invalid("ui.confirm", json!({ "timeout_ms": MAX_TIMEOUT_MS + 1 })).contains("timeout_ms")
    );
    let fine = prompt(
        "ui.confirm",
        json!({ "title": "t".repeat(MAX_TITLE), "message": "a\nb", "tab": 3, "timeout_ms": MAX_TIMEOUT_MS }),
    );
    fine.validate().expect("valid");
    assert_eq!(fine.tab(), Some(TabId(3)));
    assert_eq!(fine.message(), Some("a\nb"));
    assert_eq!(fine.timeout(), Some(Duration::from_millis(MAX_TIMEOUT_MS)));
}

#[test]
fn invalid_option_lists_and_defaults_are_refused() {
    invalid("ui.select", json!({ "options": [] }));
    invalid("ui.select", json!({ "options": options(&["a", "a"]) }));
    invalid(
        "ui.select",
        json!({ "options": options(&["a", "b"]), "default": "c" }),
    );
    invalid(
        "ui.select",
        json!({ "options": [{ "value": "a", "disabled": true }, { "value": "b" }], "default": "a" }),
    );
    invalid(
        "ui.select",
        json!({ "options": [{ "value": "a", "disabled": true }] }),
    );
    invalid("ui.choose", json!({ "buttons": options(&["a"]) }));
    invalid(
        "ui.choose",
        json!({ "buttons": options(&["a", "b", "c", "d", "e", "f", "g"]) }),
    );
    invalid(
        "ui.choose",
        json!({ "buttons": options(&["a", "b"]), "default": "c" }),
    );
    invalid("ui.form", json!({ "fields": [] }));
    invalid(
        "ui.form",
        json!({ "fields": [{ "name": "a", "type": "integer", "default": "x" }] }),
    );
    invalid(
        "ui.confirm",
        json!({ "yes_label": "y".repeat(MAX_LABEL + 1) }),
    );
}

#[test]
fn checklist_bounds_must_fit_the_options() {
    let opts = options(&["a", "b", "c"]);

    assert!(
        invalid(
            "ui.checklist",
            json!({ "options": opts, "min": 3, "max": 2 })
        )
        .contains("min is above max")
    );
    assert!(invalid("ui.checklist", json!({ "options": opts, "min": 4 })).contains("min"));
    assert!(invalid("ui.checklist", json!({ "options": opts, "max": 4 })).contains("max"));
    invalid("ui.checklist", json!({ "options": opts, "max": 0 }));
    prompt(
        "ui.checklist",
        json!({ "options": opts, "min": 3, "max": 3 }),
    )
    .validate()
    .expect("valid");
}

#[test]
fn input_rules_are_checked_like_a_string_field() {
    invalid("ui.input", json!({ "pattern": "(" }));
    invalid("ui.input", json!({ "max_length": 0 }));
    let message = invalid("ui.input", json!({ "default": "abc", "max_length": 2 }));
    assert!(!message.contains("`value`"), "{message}");
    invalid(
        "ui.input",
        json!({ "placeholder": "p".repeat(MAX_LABEL + 1) }),
    );
    prompt(
        "ui.input",
        json!({ "default": "ab", "max_length": 2, "pattern": "^[a-z]+$", "multiline": true }),
    )
    .validate()
    .expect("valid");
}

#[test]
fn an_unattended_run_gets_each_kinds_default() {
    let cases = [
        (
            "ui.confirm",
            json!({ "default": true }),
            json!({ "confirmed": true }),
        ),
        (
            "ui.confirm",
            json!({ "default": false }),
            json!({ "confirmed": false }),
        ),
        (
            "ui.select",
            json!({ "options": options(&["a", "b"]), "default": "b" }),
            json!({ "submitted": true, "value": "b" }),
        ),
        (
            "ui.choose",
            json!({ "buttons": options(&["a", "b"]), "default": "a" }),
            json!({ "submitted": true, "value": "a" }),
        ),
        (
            "ui.input",
            json!({ "default": "Lab" }),
            json!({ "submitted": true, "value": "Lab" }),
        ),
        (
            "ui.checklist",
            json!({ "options": [
                { "value": "a", "checked": true },
                { "value": "b" },
                { "value": "c", "checked": true, "disabled": true },
            ] }),
            json!({ "submitted": true, "values": ["a", "c"] }),
        ),
        (
            "ui.form",
            json!({ "fields": [
                { "name": "folder", "type": "string", "default": "Lab", "required": true },
                { "name": "ratio", "type": "number", "default": 2 },
                { "name": "note", "type": "string" },
                { "name": "targets", "type": "multichoice", "choices": options(&["a", "b"]), "default": ["b"] },
            ] }),
            json!({ "submitted": true, "values": { "folder": "Lab", "ratio": 2.0, "targets": ["b"] } }),
        ),
    ];

    for (method, params, expected) in cases {
        let prompt = prompt(method, params);
        prompt.validate().expect("valid");
        assert_eq!(
            prompt.unattended_answer().expect(method),
            expected,
            "{method}"
        );
    }
}

#[test]
fn an_unattended_run_without_a_default_fails_with_a_way_out() {
    for (method, params) in [
        ("ui.confirm", json!({})),
        ("ui.select", json!({ "options": options(&["a"]) })),
        ("ui.choose", json!({ "buttons": options(&["a", "b"]) })),
        ("ui.checklist", json!({ "options": options(&["a"]) })),
        ("ui.input", json!({})),
    ] {
        assert_eq!(
            unattended_error(&prompt(method, params)),
            format!(
                "this run is unattended (scheduler or --non-interactive): `{method}` needs an \
                 answer; pass a default or run it from the Scripts panel"
            )
        );
    }
    let form = prompt(
        "ui.form",
        json!({ "fields": [
            { "name": "optional", "type": "string" },
            { "name": "folder", "type": "string", "required": true },
            { "name": "later", "type": "string", "required": true },
        ] }),
    );
    let message = unattended_error(&form);
    assert!(message.contains("field `folder` is required"), "{message}");
    assert!(message.starts_with("this run is unattended"), "{message}");
}

#[test]
fn an_unattended_checklist_default_must_satisfy_its_bounds() {
    let checklist = prompt(
        "ui.checklist",
        json!({ "options": [{ "value": "a", "checked": true }, { "value": "b" }], "min": 2 }),
    );

    let message = unattended_error(&checklist);
    assert!(message.contains("at least 2"), "{message}");
}

#[test]
fn a_dismissed_dialog_is_not_an_error() {
    assert_eq!(
        prompt("ui.confirm", json!({}))
            .answer(UiAnswer::Dismissed)
            .expect("answer"),
        json!({ "confirmed": false })
    );
    for (method, params) in [
        ("ui.select", json!({ "options": options(&["a"]) })),
        ("ui.choose", json!({ "buttons": options(&["a", "b"]) })),
        ("ui.checklist", json!({ "options": options(&["a"]) })),
        ("ui.input", json!({})),
        (
            "ui.form",
            json!({ "fields": [{ "name": "a", "type": "string", "required": true }] }),
        ),
    ] {
        assert_eq!(
            prompt(method, params)
                .answer(UiAnswer::Dismissed)
                .expect(method),
            json!({ "submitted": false })
        );
    }
}

#[test]
fn an_answer_the_prompt_does_not_offer_never_reaches_the_script() {
    let select = prompt(
        "ui.select",
        json!({ "options": [{ "value": "a" }, { "value": "b", "disabled": true }] }),
    );
    let checklist = prompt(
        "ui.checklist",
        json!({ "options": [
            { "value": "a" }, { "value": "b" }, { "value": "c", "disabled": true, "checked": true },
        ], "max": 2 }),
    );
    let input = prompt("ui.input", json!({ "pattern": "^[0-9]+$" }));
    let form = prompt(
        "ui.form",
        json!({ "fields": [
            { "name": "n", "type": "integer", "max": 5, "required": true },
        ] }),
    );
    let mut unknown = BTreeMap::new();
    unknown.insert("n".to_owned(), FormValue::Integer(1));
    unknown.insert("x".to_owned(), FormValue::Integer(1));

    let refused = [
        (&select, UiAnswer::Select("b".into())),
        (&select, UiAnswer::Select("z".into())),
        (&select, UiAnswer::Choose("a".into())),
        (&select, UiAnswer::Confirm(true)),
        (&checklist, UiAnswer::Checklist(vec!["a".into()])),
        (
            &checklist,
            UiAnswer::Checklist(vec!["a".into(), "b".into(), "c".into()]),
        ),
        (
            &checklist,
            UiAnswer::Checklist(vec!["c".into(), "c".into()]),
        ),
        (&input, UiAnswer::Input("12a".into())),
        (&form, UiAnswer::Form(BTreeMap::new())),
        (&form, UiAnswer::Form(unknown)),
        (
            &form,
            UiAnswer::Form(BTreeMap::from([("n".to_owned(), FormValue::Integer(6))])),
        ),
    ];
    for (prompt, answer) in refused {
        let err = prompt
            .answer(answer.clone())
            .expect_err(&format!("{answer:?}"));
        assert_eq!(err.kind, ErrorKind::Unavailable, "{answer:?}: {err}");
        assert!(err.message.contains(prompt.method()), "{err}");
    }
}

#[test]
fn accepted_answers_have_the_documented_shape() {
    let choose = prompt(
        "ui.choose",
        json!({ "buttons": options(&["retry", "skip"]) }),
    );
    let checklist = prompt(
        "ui.checklist",
        json!({ "options": options(&["a", "b", "c"]), "min": 1 }),
    );
    let form = prompt(
        "ui.form",
        json!({ "fields": [
            { "name": "folder", "type": "string" },
            { "name": "dry_run", "type": "boolean" },
            { "name": "retries", "type": "integer" },
            { "name": "ratio", "type": "number" },
            { "name": "targets", "type": "multichoice", "choices": options(&["a", "b"]) },
        ] }),
    );
    let values = BTreeMap::from([
        ("folder".to_owned(), FormValue::Text("Lab".into())),
        ("dry_run".to_owned(), FormValue::Bool(true)),
        ("retries".to_owned(), FormValue::Integer(3)),
        ("ratio".to_owned(), FormValue::Integer(1)),
        (
            "targets".to_owned(),
            FormValue::List(vec!["a".into(), "b".into()]),
        ),
    ]);

    assert_eq!(
        prompt("ui.confirm", json!({}))
            .answer(UiAnswer::Confirm(true))
            .expect("confirm"),
        json!({ "confirmed": true })
    );
    assert_eq!(
        choose
            .answer(UiAnswer::Choose("skip".into()))
            .expect("choose"),
        json!({ "submitted": true, "value": "skip" })
    );
    assert_eq!(
        checklist
            .answer(UiAnswer::Checklist(vec!["c".into(), "a".into()]))
            .expect("checklist"),
        json!({ "submitted": true, "values": ["a", "c"] })
    );
    assert_eq!(
        prompt("ui.input", json!({ "multiline": true }))
            .answer(UiAnswer::Input("a\nb".into()))
            .expect("input"),
        json!({ "submitted": true, "value": "a\nb" })
    );
    assert_eq!(
        form.answer(UiAnswer::Form(values)).expect("form"),
        json!({ "submitted": true, "values": {
            "folder": "Lab", "dry_run": true, "retries": 3, "ratio": 1.0, "targets": ["a", "b"],
        } })
    );
}
