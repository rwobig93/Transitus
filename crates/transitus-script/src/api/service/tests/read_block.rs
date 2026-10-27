use super::*;

/// Tab 1 shows a saved session, tab 2 a quick connect; `run_command` answers when asked.
async fn with_saved_tab(blocked: bool) -> (Fixture, Value) {
    let f = fixture_with(
        LockedFields::default(),
        FakeHost {
            open: vec![TabId(1), TabId(2)],
            command_output: Some(CommandOutput {
                mode: crate::api::CommandMode::Shell,
                stdout: "ok\n".into(),
                stderr: String::new(),
                exit_status: Some(0),
                signal: None,
                truncated: false,
                completed_by: crate::api::CompletedBy::Exit,
            }),
            ..FakeHost::default()
        },
    );
    let session = f
        .call(
            "sessions.create",
            json!({ "name": "vault-host", "protocol": ssh_protocol(), "scripts_read_blocked": blocked }),
        )
        .await
        .expect("create");
    let id: SessionId = serde_json::from_value(session["id"].clone()).expect("id");
    f.host.sessions.lock().expect("lock").insert(TabId(1), id);
    (f, session)
}

/// Every call that returns text of tab `tab` or runs a command in it.
fn reads(tab: u64) -> [(&'static str, Value); 5] {
    [
        ("tabs.read_screen", json!({ "tab": tab })),
        ("tabs.read_scrollback", json!({ "tab": tab, "lines": 10 })),
        ("tabs.read_text", json!({ "tab": tab })),
        (
            "tabs.wait_for",
            json!({ "tab": tab, "pattern": "$ ", "timeout_ms": 50 }),
        ),
        (
            "tabs.run_command",
            json!({ "tab": tab, "command": "id", "timeout_ms": 5000, "mode": "shell" }),
        ),
    ]
}

fn unattended() -> CallOrigin {
    CallOrigin::new("nightly.lua", false)
}

#[tokio::test]
async fn a_blocked_session_refuses_every_read_and_runs_nothing() {
    let (f, _) = with_saved_tab(true).await;

    for (method, params) in reads(1) {
        let err = f.call(method, params).await.expect_err(method);

        assert_eq!(err.kind, ErrorKind::PermissionDenied, "{method}");
        assert_eq!(
            err.message, "this session does not let scripts read its tab",
            "{method}"
        );
    }
    assert!(f.host.text_reads.lock().expect("lock").is_empty());
    assert!(
        f.host.commands.lock().expect("lock").is_empty(),
        "the command was not sent"
    );
}

#[tokio::test]
async fn input_and_a_quick_connect_tab_are_not_blocked() {
    let (f, _) = with_saved_tab(true).await;

    f.call("tabs.send_text", json!({ "tab": 1, "text": "ls\r" }))
        .await
        .expect("typing is not reading");
    f.call("tabs.send_keys", json!({ "tab": 1, "keys": ["enter"] }))
        .await
        .expect("keys are not reading");
    let screen = f
        .call("tabs.read_screen", json!({ "tab": 2 }))
        .await
        .expect("a quick connect has no session to block it");

    assert_eq!(screen["lines"], json!(["$ "]));
}

#[tokio::test]
async fn an_unblocked_session_is_read_as_before() {
    let (f, session) = with_saved_tab(false).await;

    for (method, params) in reads(1) {
        if method == "tabs.wait_for" {
            // The fake never matches: getting to the timeout means the read was admitted.
            let err = f.call(method, params).await.expect_err("never matches");
            assert_eq!(err.kind, ErrorKind::Timeout);
        } else {
            f.call(method, params).await.expect(method);
        }
    }
    assert!(session.get("scripts_read_blocked").is_none(), "{session}");
}

#[tokio::test]
async fn the_block_is_read_from_the_saved_session_on_every_call() {
    let (f, mut session) = with_saved_tab(false).await;
    let read = || f.call("tabs.read_screen", json!({ "tab": 1 }));
    read().await.expect("readable");

    session["scripts_read_blocked"] = json!(true);
    let stored = f
        .call_with(
            &unattended(),
            "sessions.update",
            json!({ "session": session.clone() }),
        )
        .await
        .expect("any run may block");
    let blocked = read().await.expect_err("blocked");
    session["scripts_read_blocked"] = json!(false);
    f.call("sessions.update", json!({ "session": session }))
        .await
        .expect("attended");

    assert_eq!(stored["scripts_read_blocked"], json!(true));
    assert_eq!(blocked.kind, ErrorKind::PermissionDenied);
    read().await.expect("readable again");
}

#[tokio::test]
async fn only_an_attended_run_lifts_the_block() {
    let (f, session) = with_saved_tab(true).await;
    let id = session["id"].clone();
    let update = |blocked: Option<bool>| {
        let mut next = session.clone();
        match blocked {
            Some(blocked) => next["scripts_read_blocked"] = json!(blocked),
            None => {
                next.as_object_mut()
                    .expect("object")
                    .remove("scripts_read_blocked");
            }
        }
        json!({ "session": next })
    };

    let refused = f
        .call_with(&unattended(), "sessions.update", update(Some(false)))
        .await
        .expect_err("unattended");
    let kept = f
        .call_with(&unattended(), "sessions.update", update(None))
        .await
        .expect("absent keeps the block");
    let still = f
        .call("sessions.get", json!({ "id": id }))
        .await
        .expect("get");
    let lifted = f
        .call_with(
            &CallOrigin::new("nightly.lua", true),
            "sessions.update",
            update(Some(false)),
        )
        .await
        .expect("attended");

    assert_eq!(refused.kind, ErrorKind::PermissionDenied);
    assert_eq!(kept["scripts_read_blocked"], json!(true));
    assert_eq!(still["scripts_read_blocked"], json!(true));
    assert!(lifted.get("scripts_read_blocked").is_none(), "{lifted}");
    f.call("tabs.read_screen", json!({ "tab": 1 }))
        .await
        .expect("readable once lifted");
}

#[test]
fn every_call_that_returns_tab_text_is_gated_and_typing_is_not() {
    let gated = |method: &str, params: Value| {
        let request = Request::from_json(method, params).expect(method);
        TextRead::of(&request)
    };

    for (method, params) in reads(3) {
        assert_eq!(gated(method, params), TextRead::Tab(TabId(3)), "{method}");
    }
    for (method, params) in [
        ("tabs.send_text", json!({ "tab": 3, "text": "x" })),
        ("tabs.send_keys", json!({ "tab": 3, "keys": ["enter"] })),
        ("tabs.list", Value::Null),
        ("tabs.disconnect", json!({ "tab": 3 })),
    ] {
        assert_eq!(gated(method, params), TextRead::None, "{method}");
    }
}
