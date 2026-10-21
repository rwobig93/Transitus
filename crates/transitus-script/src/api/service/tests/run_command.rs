use super::*;
use crate::api::model::{CommandMode, CompletedBy};

const HANDLE: &str = "sec_0123456789abcdef0123456789abcdef";

fn output() -> CommandOutput {
    CommandOutput {
        mode: CommandMode::Exec,
        stdout: "up 3 days\n".into(),
        stderr: String::new(),
        exit_status: Some(0),
        signal: None,
        truncated: false,
        completed_by: CompletedBy::Exit,
    }
}

fn running(output: Option<CommandOutput>) -> Fixture {
    fixture_with(
        LockedFields::default(),
        FakeHost {
            command_output: output,
            ..FakeHost::default()
        },
    )
}

impl Fixture {
    async fn run(&self, params: Value, origin: &CallOrigin) -> Result<Value, ApiError> {
        let request = Request::from_json("tabs.run_command", params)?;
        self.api.call_as(request, origin, &CancelToken::new()).await
    }

    fn commands(&self) -> Vec<(CallOrigin, RunCommandSpec)> {
        self.host.commands.lock().expect("lock").clone()
    }
}

#[tokio::test]
async fn a_command_reaches_the_host_with_its_origin_and_returns_the_output() {
    let f = running(Some(output()));
    let origin = CallOrigin::new("inventory.lua", false);

    let result = f
        .run(
            json!({ "tab": 4, "command": "uptime", "timeout_ms": 5000, "mode": "exec" }),
            &origin,
        )
        .await
        .expect("ran");

    assert_eq!(result, serde_json::to_value(output()).expect("json"));
    let commands = f.commands();
    assert_eq!(commands.len(), 1);
    assert_eq!(commands[0].0, origin);
    assert_eq!(commands[0].1.tab(), TabId(4));
    assert_eq!(commands[0].1.command(), "uptime");
}

#[tokio::test]
async fn a_host_that_cannot_run_commands_is_unavailable() {
    let fixture = crate::host::test_support::Fixture::new();
    let request = Request::from_json(
        "tabs.run_command",
        json!({ "tab": 1, "command": "uptime", "timeout_ms": 1000 }),
    )
    .expect("request");

    let err = fixture
        .api
        .call(request, &CancelToken::new())
        .await
        .expect_err("no run_command");

    assert_eq!(err.kind, ErrorKind::Unavailable);
}

#[tokio::test]
async fn a_secret_input_without_a_handle_of_the_run_never_reaches_the_host() {
    let f = running(Some(output()));

    let err = f
        .run(
            json!({ "tab": 1, "command": "sudo -k id", "timeout_ms": 1000,
                    "secret_input": { "handle": HANDLE, "prompt": "(?i)password" } }),
            &CallOrigin::anonymous(),
        )
        .await
        .expect_err("not a handle of this caller");

    assert_eq!(err.kind, ErrorKind::InvalidRequest);
    assert_eq!(err.message, "unknown secret handle");
    assert!(f.commands().is_empty(), "the host was not called");
}

#[tokio::test(start_paused = true)]
async fn a_command_that_never_finishes_fails_with_a_timeout_and_no_output() {
    let f = running(None);

    let err = f
        .run(
            json!({ "tab": 1, "command": "tail -f log", "timeout_ms": 250 }),
            &CallOrigin::anonymous(),
        )
        .await
        .expect_err("timed out");

    assert_eq!(err.kind, ErrorKind::Timeout);
    assert!(err.message.contains("250 ms"), "{err}");
    assert!(!err.message.contains("tail"), "the command is not repeated");
    assert_eq!(f.commands().len(), 1);
}

#[tokio::test]
async fn a_cancelled_token_aborts_a_running_command() {
    let f = running(None);
    let cancel = CancelToken::new();
    let request = Request::from_json(
        "tabs.run_command",
        json!({ "tab": 1, "command": "sleep 60", "timeout_ms": 60_000 }),
    )
    .expect("request");

    let (result, ()) = tokio::join!(f.api.call(request, &cancel), async {
        tokio::task::yield_now().await;
        cancel.cancel();
    });

    assert_eq!(result.expect_err("cancelled").kind, ErrorKind::Cancelled);
    assert_eq!(f.commands().len(), 1, "the host was running it");
}
