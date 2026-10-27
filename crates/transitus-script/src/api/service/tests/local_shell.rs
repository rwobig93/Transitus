use uuid::Uuid;

use super::*;

/// Tab 1 is an SSH tab, tab 2 a local shell.
fn with_local_tab() -> Fixture {
    fixture_with(
        LockedFields::default(),
        FakeHost {
            open: vec![TabId(1), TabId(2)],
            local: vec![TabId(2)],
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
    )
}

/// A run holding every scope but `tabs:local`.
fn without_scope() -> CallOrigin {
    CallOrigin::new("deploy.lua", false).with_local_shells(LocalShellAccess::Refused)
}

/// The same run holding `tabs:local` too.
fn with_scope() -> CallOrigin {
    CallOrigin::new("deploy.lua", false).with_local_shells(LocalShellAccess::Allowed)
}

fn local_shell() -> Value {
    json!({ "protocol": "LocalShell" })
}

/// Every call that types into or runs a command in tab `tab`.
fn typing(tab: u64) -> [(&'static str, Value); 4] {
    [
        (
            "tabs.send_text",
            json!({ "tab": tab, "text": "rm -rf ~\r" }),
        ),
        ("tabs.send_keys", json!({ "tab": tab, "keys": ["Enter"] })),
        (
            "tabs.run_command",
            json!({ "tab": tab, "command": "id", "timeout_ms": 5000, "mode": "shell" }),
        ),
        (
            "button_bars.invoke",
            json!({ "tab": tab, "bar": Uuid::nil(), "button": 0 }),
        ),
    ]
}

impl Fixture {
    pub(super) async fn call_with(
        &self,
        origin: &CallOrigin,
        method: &str,
        params: Value,
    ) -> Result<Value, ApiError> {
        let request = Request::from_json(method, params)?;
        self.api.call_as(request, origin, &CancelToken::new()).await
    }

    fn typed(&self) -> usize {
        self.host.sent.lock().expect("lock").len() + self.host.commands.lock().expect("lock").len()
    }

    async fn create_local(&self, origin: &CallOrigin) -> Result<Value, ApiError> {
        self.call_with(
            origin,
            "sessions.create",
            json!({ "name": "here", "protocol": local_shell() }),
        )
        .await
    }
}

#[tokio::test]
async fn typing_into_a_local_shell_tab_needs_tabs_local() {
    let f = with_local_tab();

    for (method, params) in typing(2) {
        let err = f
            .call_with(&without_scope(), method, params)
            .await
            .expect_err(method);
        assert_eq!(err.kind, ErrorKind::TabOutOfScope, "{method}: {err}");
        assert!(
            err.message.contains("`tabs:local`") && err.message.contains("tab 2"),
            "{method}: {err}"
        );
    }
    assert_eq!(f.typed(), 0, "nothing reached the local shell");

    for (method, params) in typing(2) {
        f.call_with(&with_scope(), method, params)
            .await
            .expect(method);
    }
    assert_eq!(
        f.typed(),
        3,
        "send_text, send_keys and run_command reached it"
    );
}

#[tokio::test]
async fn typing_into_other_tabs_and_reading_a_local_shell_need_no_tabs_local() {
    let f = with_local_tab();

    for (method, params) in typing(1) {
        f.call_with(&without_scope(), method, params)
            .await
            .expect(method);
    }
    for (method, params) in [
        ("tabs.read_screen", json!({ "tab": 2 })),
        ("tabs.read_scrollback", json!({ "tab": 2, "lines": 10 })),
        ("tabs.read_text", json!({ "tab": 2 })),
        ("tabs.disconnect", json!({ "tab": 2 })),
        ("tabs.list", Value::Null),
    ] {
        f.call_with(&without_scope(), method, params)
            .await
            .expect(method);
    }
    let wait = f
        .call_with(
            &without_scope(),
            "tabs.wait_for",
            json!({ "tab": 2, "pattern": "$ ", "timeout_ms": 10 }),
        )
        .await
        .expect_err("never matches");
    assert_eq!(wait.kind, ErrorKind::Timeout, "{wait}");
}

#[tokio::test]
async fn a_broadcast_reaching_a_local_shell_tab_needs_tabs_local() {
    let local = with_local_tab();
    let remote = fixture();
    let all = json!({ "target": { "kind": "all_tabs_in_window" }, "text": "x" });

    let refused = local
        .call_with(&without_scope(), "broadcast.send", all.clone())
        .await
        .expect_err("reaches tab 2");
    let allowed = local
        .call_with(&with_scope(), "broadcast.send", all.clone())
        .await
        .expect("allowed");
    remote
        .call_with(&without_scope(), "broadcast.send", all)
        .await
        .expect("no local shell open");

    assert_eq!(refused.kind, ErrorKind::TabOutOfScope, "{refused}");
    assert!(refused.message.contains("`tabs:local`"), "{refused}");
    assert_eq!(allowed, json!({ "tabs": [1, 2] }));
    assert_eq!(local.host.broadcasts.lock().expect("lock").len(), 1);
}

#[tokio::test]
async fn saving_or_opening_a_local_shell_session_needs_tabs_local() {
    let f = fixture();

    let created = f.create_local(&without_scope()).await.expect_err("create");
    let session = f.create_local(&with_scope()).await.expect("created");
    let mut renamed = session.clone();
    renamed["name"] = json!("there");
    let updated = f
        .call_with(
            &without_scope(),
            "sessions.update",
            json!({ "session": renamed.clone() }),
        )
        .await
        .expect_err("update");
    let opened = f
        .call_with(
            &without_scope(),
            "sessions.connect",
            json!({ "id": session["id"] }),
        )
        .await
        .expect_err("connect");

    for err in [created, updated, opened] {
        assert_eq!(err.kind, ErrorKind::PermissionDenied, "{err}");
        assert!(err.message.contains("`tabs:local`"), "{err}");
    }
    f.call_with(
        &with_scope(),
        "sessions.update",
        json!({ "session": renamed }),
    )
    .await
    .expect("updated with the scope");
    let reached = f
        .call_with(
            &with_scope(),
            "sessions.connect",
            json!({ "id": session["id"] }),
        )
        .await
        .expect_err("the fake host cannot connect");
    assert_eq!(reached.kind, ErrorKind::Unavailable, "it reached the host");
}

#[tokio::test]
async fn an_ssh_session_to_localhost_needs_no_tabs_local() {
    let f = fixture();
    let mut ssh = ssh_protocol();
    ssh["host"] = json!("localhost");

    let created = f
        .call_with(
            &without_scope(),
            "sessions.create",
            json!({ "name": "loopback", "protocol": ssh }),
        )
        .await
        .expect("created");

    assert_eq!(created["protocol"]["protocol"], "Ssh");
}

#[tokio::test]
async fn turning_local_shells_off_refuses_saving_and_opening_them_for_everyone() {
    let open = fixture();
    let session = open.create_local(&with_scope()).await.expect("created");
    let f = Fixture {
        api: Api::open(
            open.dir.path(),
            LockedFields {
                local_shell_sessions: true,
                ..LockedFields::default()
            },
            open.host.clone(),
        )
        .expect("open"),
        ..open
    };
    let mut changed = session.clone();
    changed["name"] = json!("there");

    let created = f.create_local(&with_scope()).await.expect_err("create");
    let updated = f
        .call("sessions.update", json!({ "session": changed }))
        .await
        .expect_err("update");
    let opened = f
        .call("sessions.connect", json!({ "id": session["id"] }))
        .await
        .expect_err("connect");

    for err in [created, updated, opened] {
        assert_eq!(err.kind, ErrorKind::PermissionDenied, "{err}");
        assert!(err.message.contains("turned off"), "{err}");
    }
    f.call(
        "sessions.create",
        json!({ "name": "ssh", "protocol": ssh_protocol() }),
    )
    .await
    .expect("other sessions are unaffected");
}
