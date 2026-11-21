use std::collections::BTreeMap;

use serde_json::{Value, json};
use transitus_core::model::FolderId;
use uuid::Uuid;

use super::*;
use crate::api::model::CommandMode;

#[test]
fn a_wait_for_without_a_timeout_is_rejected() {
    let missing = Request::from_json("tabs.wait_for", json!({ "tab": 1, "pattern": "$ " }));
    let zero = Request::from_json(
        "tabs.wait_for",
        json!({ "tab": 1, "pattern": "$ ", "timeout_ms": 0 }),
    );

    let missing = missing.expect_err("no timeout");
    assert_eq!(missing.kind, ErrorKind::InvalidRequest);
    assert!(
        missing.message.contains("timeout_ms"),
        "{}",
        missing.message
    );
    assert_eq!(
        zero.expect_err("zero timeout").kind,
        ErrorKind::InvalidRequest
    );
}

#[test]
fn a_wait_for_cannot_be_built_with_a_zero_or_unbounded_timeout() {
    let pattern = || WaitPattern::literal("login:").expect("pattern");

    assert!(WaitForRequest::new(TabId(1), pattern(), Duration::ZERO).is_err());
    assert!(WaitForRequest::new(TabId(1), pattern(), MAX_WAIT + Duration::from_millis(1)).is_err());
    assert!(WaitForRequest::new(TabId(1), pattern(), MAX_WAIT).is_ok());
}

#[test]
fn a_wait_for_round_trips_through_its_wire_form() {
    let request = Request::from_json(
        "tabs.wait_for",
        json!({ "tab": 7, "pattern": "[#$] $", "regex": true, "timeout_ms": 1500 }),
    )
    .expect("valid");

    let Request::WaitFor(wait) = &request else {
        panic!("not a wait-for: {request:?}");
    };
    assert_eq!(wait.timeout(), Duration::from_millis(1500));
    assert!(wait.pattern().is_regex());
    let wire = serde_json::to_value(&request).expect("serialize");
    assert_eq!(
        wire,
        json!({ "method": "tabs.wait_for", "params": { "tab": 7, "pattern": "[#$] $", "regex": true, "timeout_ms": 1500 } })
    );
}

const HANDLE: &str = "sec_0123456789abcdef0123456789abcdef";

fn run(params: Value) -> Result<RunCommandRequest, ApiError> {
    match Request::from_json("tabs.run_command", params)? {
        Request::RunCommand(request) => Ok(request),
        other => panic!("not a run-command: {other:?}"),
    }
}

/// `tabs.run_command` params: `uptime` on tab 1 within a second, with `extra` merged in.
fn run_with(extra: Value) -> Result<RunCommandRequest, ApiError> {
    let mut params = json!({ "tab": 1, "command": "uptime", "timeout_ms": 1000 });
    for (key, value) in extra.as_object().expect("object") {
        params[key] = value.clone();
    }
    run(params)
}

fn refused(extra: Value) -> String {
    let err = run_with(extra.clone()).expect_err(&extra.to_string());
    assert_eq!(err.kind, ErrorKind::InvalidRequest, "{extra}: {err}");
    err.message
}

#[test]
fn a_run_command_round_trips_through_its_wire_form() {
    let params = json!({
        "tab": 12, "command": "show version", "timeout_ms": 30000, "mode": "auto",
        "max_output_bytes": 1_048_576, "strip_ansi": true,
        "shell": { "completion": "prompt", "prompt": "[#>$] ?$" },
        "secret_input": { "handle": HANDLE, "prompt": "(?i)password.*: ?$" }
    });

    let request = run(params.clone()).expect("valid");

    let spec = request.spec();
    assert_eq!(
        (spec.tab(), spec.command(), spec.mode(), spec.fixed_mode()),
        (
            TabId(12),
            "show version",
            RunMode::Auto,
            Some(CommandMode::Shell)
        )
    );
    assert_eq!(spec.prompt(), Some("[#>$] ?$"));
    assert_eq!(request.timeout(), Duration::from_secs(30));
    let wire = serde_json::to_value(Request::RunCommand(request.clone())).expect("serialize");
    assert_eq!(
        wire,
        json!({ "method": "tabs.run_command", "params": params })
    );
    assert_eq!(run(wire["params"].clone()).expect("again"), request);
}

#[test]
fn a_run_command_takes_its_defaults() {
    let request = run_with(json!({})).expect("valid");

    let spec = request.spec();
    assert_eq!(spec.mode(), RunMode::Auto);
    assert_eq!(spec.fixed_mode(), None);
    assert_eq!(
        spec.max_output_bytes(),
        RunCommandSpec::DEFAULT_OUTPUT_BYTES
    );
    assert!(spec.strip_ansi());
    assert_eq!(spec.completion(), ShellCompletion::Prompt);
    assert_eq!(spec.prompt(), None);
    assert_eq!(spec.idle(), Duration::from_secs(1));
    assert!(request.secret_input().is_none());
    let idle = run_with(json!({ "shell": { "completion": "idle", "idle_ms": 200 } }));
    assert_eq!(
        idle.expect("idle").spec().idle(),
        Duration::from_millis(200)
    );
    let built = RunCommandRequest::try_from(RunCommandParams::new(
        TabId(1),
        "uptime",
        Duration::from_secs(1),
    ))
    .expect("built");
    assert_eq!(built, request);
}

#[test]
fn a_run_command_without_a_bounded_timeout_is_rejected() {
    let missing = run(json!({ "tab": 1, "command": "uptime" })).expect_err("missing");

    assert_eq!(missing.kind, ErrorKind::InvalidRequest);
    assert!(
        missing.message.contains("timeout_ms"),
        "{}",
        missing.message
    );
    refused(json!({ "timeout_ms": 0 }));
    refused(json!({ "timeout_ms": 86_400_001 }));
    assert!(run_with(json!({ "timeout_ms": 86_400_000 })).is_ok());
}

#[test]
fn the_output_cap_is_1_to_8_mib() {
    refused(json!({ "max_output_bytes": 0 }));
    refused(json!({ "max_output_bytes": 8_388_609 }));
    let most = run_with(json!({ "max_output_bytes": 8_388_608 })).expect("8 MiB");
    assert_eq!(most.spec().max_output_bytes(), 8 * 1024 * 1024);
    assert!(run_with(json!({ "max_output_bytes": 1 })).is_ok());
}

#[test]
fn the_command_is_1_to_16384_bytes_without_nul() {
    refused(json!({ "command": "" }));
    refused(json!({ "command": "x".repeat(16_385) }));
    refused(json!({ "command": "ls\u{0}rm" }));
    assert!(run_with(json!({ "command": "x".repeat(16_384) })).is_ok());
}

#[test]
fn invalid_run_command_combinations_are_refused() {
    let exec_with_shell = refused(json!({ "mode": "exec", "shell": {} }));
    assert!(exec_with_shell.contains("exec"), "{exec_with_shell}");
    refused(json!({ "command": "a\nb", "shell": { "completion": "marker" } }));
    refused(json!({ "command": "a\rb", "mode": "shell" }));
    refused(json!({ "command": "a\nb", "shell": {} }));
    refused(json!({ "shell": { "completion": "prompt", "idle_ms": 1000 } }));
    refused(json!({ "shell": { "completion": "idle", "prompt": "\\$ $" } }));
    refused(json!({ "shell": { "completion": "marker", "prompt": "\\$ $" } }));
    refused(json!({ "shell": { "completion": "idle", "idle_ms": 199 } }));
    refused(json!({ "shell": { "completion": "idle", "idle_ms": 60_001 } }));
    refused(json!({ "shell": { "prompt": "(unclosed" } }));
    refused(json!({ "shell": { "prompt": "" } }));
    refused(json!({ "secret_input": { "handle": HANDLE, "prompt": "(unclosed" } }));
    refused(json!({ "secret_input": { "handle": 7, "prompt": "word:" } }));
    assert!(
        run_with(json!({ "secret_input": { "handle": "sec_x", "prompt": "word:" } })).is_ok(),
        "the run's secret store checks the handle, so every bad one fails alike"
    );
    refused(json!({ "mode": "fork" }));
    refused(json!({ "shell": { "completion": "marker", "nonce": "x" } }));
    assert!(run_with(json!({ "command": "a\nb", "mode": "exec" })).is_ok());
    assert!(
        run_with(json!({ "command": "a\nb" })).is_ok(),
        "auto is checked later"
    );
}

#[test]
fn a_marker_command_cannot_end_with_what_breaks_the_appended_status_line() {
    let marker = |command: &str| {
        run_with(json!({ "command": command, "shell": { "completion": "marker" } }))
    };

    for command in [
        "sleep 9 &",
        "ls;",
        "ls ;  ",
        "ls |",
        "ls # list",
        "#",
        "ls;#x",
        "make \\",
        "echo 'open",
        "echo \"a\\\"",
    ] {
        let err = marker(command).expect_err(command);
        assert_eq!(err.kind, ErrorKind::InvalidRequest, "{command}");
        assert!(err.message.contains("marker"), "{command}: {err}");
    }
    for command in [
        "ls -l /etc && echo done",
        "echo a#b",
        "echo '# not a comment' \"#\" \\#",
        "echo 'a\\' b",
        "make \\ ",
    ] {
        assert!(marker(command).is_ok(), "{command}");
    }
    assert!(
        run_with(json!({ "command": "sleep 9 &", "mode": "shell" })).is_ok(),
        "only the marker appends to the command"
    );
}

#[test]
fn the_host_checks_the_mode_it_resolved() {
    let auto = run_with(json!({ "command": "a\nb" })).expect("auto");
    let marker = run_with(json!({ "command": "ls;", "mode": "auto" })).expect("auto");
    let exec = run_with(json!({ "mode": "exec" })).expect("exec");
    let shell = run_with(json!({ "shell": { "completion": "idle" } })).expect("shell");

    assert!(auto.spec().check_resolved(CommandMode::Exec).is_ok());
    let err = auto
        .spec()
        .check_resolved(CommandMode::Shell)
        .expect_err("two lines in a shell");
    assert_eq!(err.kind, ErrorKind::InvalidRequest);
    assert!(marker.spec().check_resolved(CommandMode::Shell).is_ok());
    assert!(exec.spec().check_resolved(CommandMode::Shell).is_err());
    assert!(shell.spec().check_resolved(CommandMode::Exec).is_err());
    assert!(shell.spec().check_resolved(CommandMode::Shell).is_ok());
}

#[test]
fn a_run_command_never_shows_its_command_in_debug() {
    let request = run_with(json!({
        "command": "mysql -phunter2",
        "secret_input": { "handle": HANDLE, "prompt": "word:" }
    }))
    .expect("valid");

    let debug = format!("{request:?}");
    assert!(!debug.contains("hunter2"), "{debug}");
    assert!(!debug.contains(HANDLE), "{debug}");
    assert!(debug.contains("command_bytes: 15"), "{debug}");
}

#[test]
fn an_invalid_regex_is_rejected_when_the_request_is_built() {
    let err = WaitPattern::regex("(unclosed").expect_err("invalid");

    assert_eq!(err.kind, ErrorKind::InvalidRequest);
}

#[test]
fn literal_and_regex_patterns_return_the_matched_text() {
    let literal = WaitPattern::literal("a.b").expect("literal");
    let regex = WaitPattern::regex(r"\d+ packets").expect("regex");

    assert_eq!(literal.find("xa.by"), Some("a.b"));
    assert_eq!(literal.find("xaZby"), None);
    assert_eq!(regex.find("sent 42 packets"), Some("42 packets"));
}

#[test]
fn an_unknown_method_and_unknown_params_are_told_apart() {
    let unknown = Request::from_json("vault.resolve", json!({})).expect_err("no method");
    let typo = Request::from_json("tabs.send_text", json!({ "tab": 1, "txt": "x" }))
        .expect_err("unknown field");

    assert_eq!(unknown.kind, ErrorKind::UnknownMethod);
    assert_eq!(typo.kind, ErrorKind::InvalidRequest);
}

const BAR: &str = "5d8f3b8e-6d2c-4a41-9d73-2f0a9a0f7c11";

fn invoke(params: Value) -> Result<InvokeButtonRequest, ApiError> {
    match Request::from_json("button_bars.invoke", params)? {
        Request::InvokeButton(request) => Ok(request),
        other => panic!("not an invoke: {other:?}"),
    }
}

#[test]
fn a_button_invoke_takes_the_old_three_fields_or_answers_and_use_defaults() {
    let old = invoke(json!({ "tab": 1, "bar": BAR, "button": 2 })).expect("old form");
    let new = invoke(json!({
        "tab": 1, "bar": BAR, "button": 2,
        "answers": { "Name": "Rick" }, "use_defaults": true
    }))
    .expect("new form");

    assert_eq!((old.answers, old.use_defaults), (None, false));
    assert_eq!(
        new.answers,
        Some(BTreeMap::from([("Name".to_owned(), "Rick".to_owned())]))
    );
    assert!(new.use_defaults);
    let typo = invoke(json!({ "tab": 1, "bar": BAR, "button": 2, "answer": {} }));
    assert_eq!(
        typo.expect_err("unknown field").kind,
        ErrorKind::InvalidRequest
    );
    let wrong = invoke(json!({ "tab": 1, "bar": BAR, "button": 2, "answers": { "A": 1 } }));
    assert_eq!(
        wrong.expect_err("not a string").kind,
        ErrorKind::InvalidRequest
    );
}

#[test]
fn a_button_invoke_never_shows_an_answer_in_debug() {
    let request = invoke(json!({
        "tab": 1, "bar": BAR, "button": 0, "answers": { "Password": "hunter2" }
    }))
    .expect("valid");
    let answers = ButtonAnswers::new(request.answers.clone(), false).expect("valid");

    for text in [format!("{request:?}"), format!("{answers:?}")] {
        assert!(text.contains("Password"), "{text}");
        assert!(!text.contains("hunter2"), "{text}");
    }
}

#[test]
fn button_answers_keep_their_values_and_know_when_they_are_empty() {
    let none = ButtonAnswers::new(None, false).expect("none");
    let defaults = ButtonAnswers::new(Some(BTreeMap::new()), true).expect("defaults");
    let some = ButtonAnswers::new(
        Some(BTreeMap::from([("A".to_owned(), "1".to_owned())])),
        false,
    )
    .expect("some");

    assert!(none.is_empty() && !none.use_defaults());
    assert!(defaults.is_empty() && defaults.use_defaults());
    assert_eq!(some.get("A"), Some("1"));
    assert_eq!(some.get("B"), None);
    assert_eq!(some.labels().collect::<Vec<_>>(), ["A"]);
}

#[test]
fn button_answers_hold_at_most_16_short_values_without_control_characters() {
    let one = |label: &str, value: &str| {
        ButtonAnswers::new(
            Some(BTreeMap::from([(label.to_owned(), value.to_owned())])),
            false,
        )
    };
    let many = |count: usize| {
        ButtonAnswers::new(
            Some(
                (0..count)
                    .map(|n| (format!("L{n}"), String::new()))
                    .collect(),
            ),
            false,
        )
    };

    assert!(many(16).is_ok());
    assert!(many(17).is_err());
    assert!(one("L", &"x".repeat(256)).is_ok());
    assert!(one("L", &"x".repeat(257)).is_err());
    assert!(one(&"L".repeat(257), "v").is_err());
    assert!(one("L", "a\tb").is_err());
    assert!(one("L", "a\u{9b}b").is_err());
    assert!(one("L\u{7f}", "v").is_err());
    let err = one("L", "secret\u{1b}").expect_err("control character");
    assert!(!err.message.contains("secret"), "{}", err.message);
}

#[test]
fn a_method_without_params_accepts_null() {
    let request = Request::from_json("tabs.list", serde_json::Value::Null).expect("valid");

    assert_eq!(request, Request::ListTabs(NoParams {}));
    assert_eq!(request.method(), "tabs.list");
}

fn ui_requests() -> [(&'static str, Value); 7] {
    [
        (
            "ui.confirm",
            json!({ "title": "Reboot", "message": "Reboot core-sw1?", "tab": 2, "timeout_ms": 60000,
                    "yes_label": "Reboot", "no_label": "Keep", "danger": true, "default": false }),
        ),
        (
            "ui.select",
            json!({ "options": [
                { "value": "lab", "label": "Lab", "description": "test gear", "disabled": false },
                { "value": "prod" },
            ], "default": "lab", "filter": true }),
        ),
        (
            "ui.choose",
            json!({ "buttons": [
                { "value": "retry", "label": "Retry" }, { "value": "abort", "danger": true },
            ], "default": "retry" }),
        ),
        (
            "ui.checklist",
            json!({ "options": [
                { "value": "a", "checked": true }, { "value": "b", "disabled": true },
                { "value": "c", "label": "C", "description": "d" },
            ], "min": 1, "max": 2 }),
        ),
        (
            "ui.input",
            json!({ "label": "Folder", "default": "Lab", "placeholder": "name",
                    "multiline": false, "pattern": "^[A-Za-z]+$", "max_length": 40 }),
        ),
        (
            "ui.form",
            json!({ "fields": [
                { "name": "folder", "type": "string", "default": "Lab", "required": true },
                { "name": "dry_run", "type": "boolean", "default": true },
                { "name": "retries", "type": "integer", "min": 0.0, "max": 9.0, "default": 3 },
                { "name": "targets", "type": "multichoice",
                  "choices": [{ "value": "a" }, { "value": "b" }] },
                { "name": "password", "type": "secret", "required": true, "max_length": 64 },
            ], "submit_label": "Run" }),
        ),
        (
            "ui.secret",
            json!({ "title": "sudo", "label": "Password", "confirm": true,
                    "min_length": 0, "max_length": 128 }),
        ),
    ]
}

/// `value` without the `null` members absent optional fields serialize as.
fn without_nulls(value: Value) -> Value {
    match value {
        Value::Object(map) => Value::Object(
            map.into_iter()
                .filter(|(_, v)| !v.is_null())
                .map(|(k, v)| (k, without_nulls(v)))
                .collect(),
        ),
        Value::Array(items) => Value::Array(items.into_iter().map(without_nulls).collect()),
        other => other,
    }
}

#[test]
fn every_ui_request_round_trips_through_its_wire_form() {
    for (method, params) in ui_requests() {
        let request = Request::from_json(method, params.clone()).expect(method);

        assert_eq!(request.method(), method);
        let wire = serde_json::to_value(&request).expect("serialize");
        assert_eq!(wire["method"], method);
        assert_eq!(without_nulls(wire["params"].clone()), params, "{method}");
        let again = Request::from_json(method, wire["params"].clone()).expect("again");
        assert_eq!(again, request, "{method}");
    }
}

#[test]
fn ui_requests_refuse_unknown_fields_and_need_their_lists() {
    for (method, params) in ui_requests() {
        let mut typo = params.clone();
        typo["secret"] = json!(true);
        let err = Request::from_json(method, typo).expect_err(method);
        assert_eq!(err.kind, ErrorKind::InvalidRequest, "{method}");
    }
    for (method, list) in [
        ("ui.select", "options"),
        ("ui.choose", "buttons"),
        ("ui.checklist", "options"),
        ("ui.form", "fields"),
    ] {
        let err = Request::from_json(method, json!({ "title": "t" })).expect_err(method);
        assert_eq!(err.kind, ErrorKind::InvalidRequest, "{method}");
        assert!(err.message.contains(list), "{method}: {}", err.message);
    }
    let option_typo = json!({ "options": [{ "value": "a", "checked": true }] });
    assert!(Request::from_json("ui.select", option_typo).is_err());
    assert!(Request::from_json("ui.confirm", Value::Null).is_ok());
}

#[test]
fn exactly_the_ui_methods_run_command_vault_writes_and_import_run_alone() {
    let serial: Vec<&str> = Request::METHODS
        .iter()
        .filter(|info| info.serial)
        .map(|info| info.name)
        .collect();

    // `import.apply` asks the user to confirm, so its dialog queues like a `ui.*` one.
    let mut expected = vec![
        "run.set_progress",
        "run.set_result",
        "tabs.run_command",
        "vault.set_tags",
        "vault.clear_tags",
        "secrets.set",
        "import.apply",
    ];
    expected.extend(ui_requests().map(|(method, _)| method));
    assert_eq!(serial, expected, "serial methods");
    assert!(Request::is_serial("ui.form"));
    assert!(Request::is_serial("tabs.run_command"));
    assert!(!Request::is_serial("tabs.read_screen"));
    assert!(!Request::is_serial("fs.read"));
}

#[test]
fn method_names_are_unique_and_namespaced() {
    let mut names: Vec<&str> = Request::METHODS.iter().map(|m| m.name).collect();
    names.sort_unstable();
    names.dedup();

    assert_eq!(names.len(), Request::METHODS.len());
    for info in Request::METHODS {
        assert!(info.name.contains('.'), "{}", info.name);
        assert!(!info.description().is_empty(), "{}", info.name);
    }
}

/// What [`Request::tab_targets`] says of a method called on tab 1 (`ui.*` without a tab).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Reach {
    NoTab,
    Tab1,
    Tabs1,
}

/// Every method and the tabs it acts on. A method missing here fails the test below, so a
/// new method is classified on purpose, never by default.
const REACH: &[(&str, Reach)] = &[
    ("api.version", Reach::NoTab),
    ("run.info", Reach::NoTab),
    ("run.set_progress", Reach::NoTab),
    ("run.set_result", Reach::NoTab),
    ("sessions.list", Reach::NoTab),
    ("sessions.get", Reach::NoTab),
    ("sessions.get_effective", Reach::NoTab),
    ("sessions.create", Reach::NoTab),
    ("sessions.update", Reach::NoTab),
    ("sessions.move", Reach::NoTab),
    ("sessions.delete", Reach::NoTab),
    ("sessions.connect", Reach::NoTab),
    ("folders.list", Reach::NoTab),
    ("folders.create", Reach::NoTab),
    ("folders.rename", Reach::NoTab),
    ("folders.move", Reach::NoTab),
    ("folders.delete", Reach::NoTab),
    ("profiles.list", Reach::NoTab),
    ("profiles.get_default", Reach::NoTab),
    ("profiles.get", Reach::NoTab),
    ("profiles.create", Reach::NoTab),
    ("profiles.update", Reach::NoTab),
    ("profiles.delete", Reach::NoTab),
    ("profiles.set_default", Reach::NoTab),
    ("tabs.list", Reach::NoTab),
    ("tabs.disconnect", Reach::Tab1),
    ("tabs.send_text", Reach::Tab1),
    ("tabs.send_keys", Reach::Tab1),
    ("tabs.read_screen", Reach::Tab1),
    ("tabs.read_scrollback", Reach::Tab1),
    ("tabs.read_text", Reach::Tab1),
    ("tabs.wait_for", Reach::Tab1),
    ("tabs.run_command", Reach::Tab1),
    ("broadcast.send", Reach::Tabs1),
    ("button_bars.list", Reach::NoTab),
    ("button_bars.invoke", Reach::Tab1),
    ("vault.list", Reach::NoTab),
    ("vault.find", Reach::NoTab),
    ("vault.set_tags", Reach::NoTab),
    ("vault.clear_tags", Reach::NoTab),
    ("secrets.get", Reach::NoTab),
    ("secrets.set", Reach::NoTab),
    ("export.write", Reach::NoTab),
    ("import.apply", Reach::NoTab),
    ("tabs.forwards", Reach::Tab1),
    ("tabs.add_forward", Reach::Tab1),
    ("tabs.remove_forward", Reach::Tab1),
    ("ui.confirm", Reach::NoTab),
    ("ui.select", Reach::NoTab),
    ("ui.choose", Reach::NoTab),
    ("ui.checklist", Reach::NoTab),
    ("ui.input", Reach::NoTab),
    ("ui.form", Reach::NoTab),
    ("ui.secret", Reach::NoTab),
];

#[test]
fn every_method_is_classified_by_the_tabs_it_acts_on() {
    let mut classified: Vec<&str> = REACH.iter().map(|(name, _)| *name).collect();
    let mut all: Vec<&str> = Request::METHODS.iter().map(|info| info.name).collect();
    classified.sort_unstable();
    all.sort_unstable();
    assert_eq!(classified, all, "every method needs a row in REACH");

    let cases = crate::host::test_support::api_cases(
        FolderId(Uuid::new_v4()),
        transitus_core::model::SessionId(Uuid::new_v4()),
    );
    let cases = cases
        .iter()
        .map(|(name, params, _)| (*name, params.clone()))
        .chain(crate::host::test_support::FREE_METHODS.map(|name| (name, Value::Null)));
    for (name, params) in cases {
        let request = Request::from_json(name, params).expect(name);
        let expected = match REACH.iter().find(|(method, _)| *method == name) {
            Some((_, Reach::NoTab)) => TabTargets::None,
            Some((_, Reach::Tab1)) => TabTargets::One(TabId(1)),
            Some((_, Reach::Tabs1)) => TabTargets::Many(vec![TabId(1)]),
            None => unreachable!("checked above"),
        };
        assert_eq!(request.tab_targets(), expected, "{name}");
    }
}

#[test]
fn a_question_with_a_tab_and_every_open_ended_broadcast_target_are_classified_too() {
    for (method, mut params) in ui_requests() {
        params["tab"] = json!(4);
        let request = Request::from_json(method, params).expect(method);
        assert_eq!(request.tab_targets(), TabTargets::One(TabId(4)), "{method}");
    }
    for target in [
        json!({ "kind": "current_tab" }),
        json!({ "kind": "all_tabs_in_window" }),
        json!({ "kind": "all_tiles_in_view" }),
        json!({ "kind": "group", "group": Uuid::new_v4() }),
    ] {
        let request =
            Request::from_json("broadcast.send", json!({ "target": target, "text": "x" }))
                .expect("broadcast");
        assert_eq!(request.tab_targets(), TabTargets::Dynamic, "{target}");
    }
}

#[test]
fn a_bound_tab_fills_in_only_a_question_that_names_no_tab() {
    let ask = |params: Value| Request::from_json("ui.confirm", params).expect("ui");
    let send =
        Request::from_json("tabs.send_text", json!({ "tab": 2, "text": "x" })).expect("send");

    assert_eq!(
        ask(json!({})).with_default_tab(TabId(3)).tab_targets(),
        TabTargets::One(TabId(3))
    );
    assert_eq!(
        ask(json!({ "tab": 5 }))
            .with_default_tab(TabId(3))
            .tab_targets(),
        TabTargets::One(TabId(5))
    );
    assert_eq!(send.clone().with_default_tab(TabId(3)), send);
}
