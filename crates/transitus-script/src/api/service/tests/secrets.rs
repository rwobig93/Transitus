use std::collections::BTreeMap;

use transitus_core::logging::Secret;

use super::*;
use crate::api::host::RunKey;
use crate::api::model::{CommandMode, CompletedBy};
use crate::api::ui::{FormValue, SecretHandle, SecretValue};

const TYPED: &str = "hunter2-typed";

fn typed() -> SecretValue {
    SecretValue::new(Secret::new(TYPED.to_owned()))
}

fn output() -> CommandOutput {
    CommandOutput {
        mode: CommandMode::Shell,
        stdout: "root\n".into(),
        stderr: String::new(),
        exit_status: None,
        signal: None,
        truncated: false,
        completed_by: CompletedBy::Prompt,
    }
}

/// A host that answers every question with `answer` and runs every command.
fn host(answer: UiAnswer) -> Fixture {
    fixture_with(
        LockedFields::default(),
        FakeHost {
            ui_answer: Some(answer),
            command_output: Some(output()),
            open: vec![TabId(1)],
            ..FakeHost::default()
        },
    )
}

/// An attended script run with its own key.
fn run() -> CallOrigin {
    CallOrigin::new("sudo.lua", true).with_run(RunKey::generate())
}

impl Fixture {
    async fn as_run(
        &self,
        method: &str,
        params: Value,
        origin: &CallOrigin,
    ) -> Result<Value, ApiError> {
        let request = Request::from_json(method, params)?;
        self.api.call_as(request, origin, &CancelToken::new()).await
    }

    async fn sudo(&self, handle: &str, origin: &CallOrigin) -> Result<Value, ApiError> {
        self.as_run(
            "tabs.run_command",
            json!({ "tab": 1, "command": "sudo -S -p '' id -u", "timeout_ms": 5000,
                    "mode": "shell",
                    "secret_input": { "handle": handle, "prompt": "(?i)password" } }),
            origin,
        )
        .await
    }

    fn typed_commands(&self) -> Vec<RunCommandSpec> {
        self.host
            .commands
            .lock()
            .expect("lock")
            .iter()
            .map(|(_, spec)| spec.clone())
            .collect()
    }
}

fn handle_of(answer: &Value) -> String {
    answer["handle"].as_str().expect("a handle").to_owned()
}

#[tokio::test]
async fn the_sudo_recipe_types_the_secret_without_the_script_ever_holding_it() {
    let f = host(UiAnswer::Secret(typed()));
    let origin = run();

    let asked = f
        .as_run("ui.secret", json!({ "label": "sudo password" }), &origin)
        .await
        .expect("asked");
    let handle = handle_of(&asked);
    let ran = f.sudo(&handle, &origin).await.expect("ran");

    assert_eq!(asked["submitted"], true);
    assert!(SecretHandle::parse(&handle).is_ok(), "{asked}");
    assert!(!asked.to_string().contains(TYPED), "{asked}");
    assert_eq!(ran["stdout"], "root\n");
    let commands = f.typed_commands();
    let secret = commands[0].secret_input().expect("a secret to type");
    assert_eq!(secret.value().expose_secret(), TYPED);
    assert_eq!(secret.prompt(), "(?i)password");
    let debug = format!("{:?}", commands[0]);
    assert!(
        !debug.contains(TYPED) && !debug.contains(&handle),
        "{debug}"
    );
    f.sudo(&handle, &origin)
        .await
        .expect("a handle works again");
}

#[tokio::test]
async fn a_foreign_forgotten_or_malformed_handle_fails_the_same_way() {
    let f = host(UiAnswer::Secret(typed()));
    let (mine, other) = (run(), run());
    let handle = handle_of(
        &f.as_run("ui.secret", json!({}), &mine)
            .await
            .expect("asked"),
    );
    let forgotten = handle_of(
        &f.as_run("ui.secret", json!({}), &other)
            .await
            .expect("asked"),
    );
    f.api.secrets().forget_run(other.run().expect("run"));

    let failures = [
        f.sudo(&handle, &other).await,
        f.sudo(&forgotten, &other).await,
        f.sudo("sec_not-a-handle", &mine).await,
        f.sudo(&handle, &CallOrigin::anonymous()).await,
    ];

    for failure in failures {
        let err = failure.expect_err("refused");
        assert_eq!(err.kind, ErrorKind::InvalidRequest);
        assert_eq!(err.message, "unknown secret handle");
    }
    assert!(f.typed_commands().is_empty(), "the host ran nothing");
    f.sudo(&handle, &mine).await.expect("its own run");
}

#[tokio::test]
async fn a_handle_is_never_typed_by_send_text_or_broadcast() {
    let f = host(UiAnswer::Secret(typed()));
    let origin = run();
    let handle = handle_of(
        &f.as_run("ui.secret", json!({}), &origin)
            .await
            .expect("asked"),
    );

    let send = f
        .as_run(
            "tabs.send_text",
            json!({ "tab": 1, "text": format!("echo {handle}\n") }),
            &origin,
        )
        .await;
    let broadcast = f
        .as_run(
            "broadcast.send",
            json!({ "target": { "kind": "tabs", "tabs": [1] }, "text": handle }),
            &origin,
        )
        .await;

    for result in [send, broadcast] {
        let err = result.expect_err("refused");
        assert_eq!(err.kind, ErrorKind::InvalidRequest);
        assert!(!err.message.contains(&handle), "{}", err.message);
    }
    assert!(f.host.sent.lock().expect("lock").is_empty());
    assert!(f.host.broadcasts.lock().expect("lock").is_empty());
}

#[tokio::test]
async fn a_secret_is_asked_only_for_an_attended_script_run() {
    let f = host(UiAnswer::Secret(typed()));
    let unattended = CallOrigin::new("nightly.lua", false).with_run(RunKey::generate());

    let without_run = f
        .as_run("ui.secret", json!({}), &CallOrigin::anonymous())
        .await;
    let nobody = f.as_run("ui.secret", json!({}), &unattended).await;
    let form = f
        .as_run(
            "ui.form",
            json!({ "fields": [{ "name": "pw", "type": "secret", "required": true }] }),
            &unattended,
        )
        .await;

    for result in [without_run, nobody, form] {
        assert_eq!(result.expect_err("refused").kind, ErrorKind::Unavailable);
    }
    assert!(
        f.host.prompts.lock().expect("lock").is_empty(),
        "no dialog was shown"
    );
}

#[tokio::test]
async fn a_form_returns_a_handle_for_each_secret_field_and_takes_no_plain_secret() {
    let f = host(UiAnswer::Form {
        values: BTreeMap::from([("user".to_owned(), FormValue::Text("root".into()))]),
        secrets: BTreeMap::from([("pw".to_owned(), typed())]),
    });
    let origin = run();
    let fields = json!({ "fields": [
        { "name": "user", "type": "string" },
        { "name": "pw", "type": "secret", "required": true },
    ] });

    let answer = f
        .as_run("ui.form", fields.clone(), &origin)
        .await
        .expect("form");

    assert_eq!(answer["values"]["user"], "root");
    let handle = answer["values"]["pw"].as_str().expect("handle");
    assert!(SecretHandle::parse(handle).is_ok());
    assert!(!answer.to_string().contains(TYPED));
    f.sudo(handle, &origin).await.expect("typed");

    let plain = host(UiAnswer::form(BTreeMap::from([(
        "pw".to_owned(),
        FormValue::Text(TYPED.into()),
    )])));
    let err = plain
        .as_run("ui.form", fields, &origin)
        .await
        .expect_err("a plain value for a secret field");
    assert_eq!(err.kind, ErrorKind::Unavailable);
    assert!(!err.message.contains(TYPED), "{}", err.message);
    assert_eq!(plain.api.secrets().held(origin.run().expect("run")), 0);
}

#[tokio::test]
async fn a_dismissed_or_invalid_secret_keeps_nothing_and_never_repeats_the_text() {
    let origin = run();
    let dismissed = host(UiAnswer::Dismissed);
    let short = host(UiAnswer::Secret(typed()));

    let answer = dismissed
        .as_run("ui.secret", json!({}), &origin)
        .await
        .expect("dismissed");
    let err = short
        .as_run("ui.secret", json!({ "min_length": 20 }), &origin)
        .await
        .expect_err("too short");

    assert_eq!(answer, json!({ "submitted": false }));
    assert_eq!(err.kind, ErrorKind::Unavailable);
    assert!(!err.message.contains(TYPED), "{}", err.message);
    for f in [dismissed, short] {
        assert_eq!(f.api.secrets().held(origin.run().expect("run")), 0);
    }
}

#[tokio::test]
async fn the_seventeenth_secret_of_a_run_is_refused() {
    let f = host(UiAnswer::Secret(typed()));
    let origin = run();

    for _ in 0..16 {
        f.as_run("ui.secret", json!({}), &origin)
            .await
            .expect("kept");
    }
    let err = f
        .as_run("ui.secret", json!({}), &origin)
        .await
        .expect_err("17th");

    assert_eq!(err.kind, ErrorKind::InvalidRequest);
    assert!(err.message.contains("16"), "{err}");
}

#[test]
fn an_invalid_secret_request_is_refused() {
    for params in [
        json!({ "max_length": 0 }),
        json!({ "max_length": 1025 }),
        json!({ "min_length": 9, "max_length": 8 }),
        json!({ "default": "x" }),
    ] {
        let invalid = Request::from_json("ui.secret", params.clone())
            .ok()
            .and_then(|request| match request {
                Request::Secret(request) => UiPrompt::Secret(request).validate().err(),
                _ => None,
            });
        let parse_error = Request::from_json("ui.secret", params.clone()).err();
        assert!(invalid.or(parse_error).is_some(), "{params}");
    }
}
