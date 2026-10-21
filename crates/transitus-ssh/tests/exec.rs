//! `ExecCapture`: output split, exit reports, caps, timeout and teardown, refusal, the
//! concurrency limit and stdin input, against the in-process fixture server.

mod common;

use std::sync::Arc;
use std::time::Duration;

use common::*;
use transitus_ssh::error::SshError;
use transitus_ssh::exec::{ExecCapture, ExecLimits};
use transitus_ssh::resources::{Resource, ResourceProbe};

const MIB: usize = 1024 * 1024;

fn limits() -> ExecLimits {
    ExecLimits {
        timeout: Duration::from_secs(10),
        max_stdout: MIB,
        max_stderr: MIB,
    }
}

struct Fixture {
    server: TestServer,
    capture: Arc<ExecCapture>,
    probe: ResourceProbe,
    // Keeps the connection open.
    _client: transitus_ssh::client::SshClient,
}

async fn fixture(behavior: Behavior) -> Fixture {
    let server = TestServer::start(behavior).await;
    let config = server.config("alice");
    let probe = config.probe.clone();
    let client = connect_with_password(&server, config).await;
    let capture = Arc::new(ExecCapture::new(&client).expect("authenticated"));
    Fixture {
        server,
        capture,
        probe,
        _client: client,
    }
}

impl Fixture {
    async fn run(&self, command: &str) -> Result<transitus_ssh::exec::ExecOutput, SshError> {
        bounded(self.capture.run(command, None, limits())).await
    }

    /// Waits until the server has seen `count` `close` messages.
    async fn wait_closed(&self, count: usize) {
        bounded(async {
            while self.server.log_with("close").len() < count {
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
        })
        .await;
    }

    /// Waits until no session channel of this connection is alive.
    async fn wait_no_channels(&self) {
        bounded(async {
            while self.probe.count(Resource::Channel) > 0 {
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
        })
        .await;
    }
}

#[tokio::test]
async fn stdout_and_stderr_come_back_apart_with_the_exit_status() {
    let fx = fixture(password_behavior()).await;

    let out = fx.run("echo a").await.unwrap();
    assert_eq!(out.stdout, b"a\n");
    assert!(out.stderr.is_empty());
    assert_eq!(out.exit_status, Some(0));
    assert_eq!(out.signal, None);
    assert!(!out.truncated);

    let err = fx.run("stderr b").await.unwrap();
    assert!(err.stdout.is_empty());
    assert_eq!(err.stderr, b"b\n");

    assert_eq!(fx.run("exit 7").await.unwrap().exit_status, Some(7));
    assert_eq!(fx.run("unknown").await.unwrap().exit_status, Some(127));
}

#[tokio::test]
async fn a_signal_is_reported_by_name() {
    let fx = fixture(password_behavior()).await;
    let out = fx.run("signal").await.unwrap();
    assert_eq!(out.signal.as_deref(), Some("TERM"));
    assert_eq!(out.exit_status, None);
}

#[tokio::test]
async fn a_server_that_never_reports_a_status_still_completes() {
    let fx = fixture(password_behavior()).await;
    let closed = fx.run("nostatus").await.unwrap();
    assert_eq!(closed.exit_status, None);

    // EOF and then silence: the run ends after the grace, not at the timeout.
    let started = std::time::Instant::now();
    let silent = fx.run("noclose").await.unwrap();
    assert_eq!(silent.exit_status, None);
    assert!(started.elapsed() < Duration::from_secs(8));
    fx.wait_no_channels().await;
}

#[tokio::test]
async fn output_past_the_cap_is_dropped_and_the_run_still_completes() {
    let fx = fixture(password_behavior()).await;
    let out = fx.run("big 5000000").await.unwrap();
    assert_eq!(out.stdout.len(), MIB);
    assert!(out.truncated);
    assert_eq!(out.exit_status, Some(0));
}

#[tokio::test]
async fn a_hanging_command_times_out_and_its_channel_is_closed() {
    let fx = fixture(password_behavior()).await;
    let limits = ExecLimits {
        timeout: Duration::from_millis(200),
        ..limits()
    };
    let err = bounded(fx.capture.run("hang", None, limits))
        .await
        .unwrap_err();
    assert!(matches!(err, SshError::ExecTimeout { after } if after == limits.timeout));

    fx.wait_closed(1).await;
    fx.wait_no_channels().await;
}

#[tokio::test]
async fn dropping_the_future_closes_the_channel() {
    let fx = fixture(password_behavior()).await;
    let run = fx.capture.run("hang", None, limits());
    // Gives the run time to open its channel, then drops it.
    let abandoned = tokio::time::timeout(Duration::from_millis(300), run).await;
    assert!(abandoned.is_err());

    fx.wait_closed(1).await;
    fx.wait_no_channels().await;
}

#[tokio::test]
async fn a_refused_exec_is_reported_and_leaves_no_channel() {
    let fx = fixture(Behavior {
        refuse_exec: true,
        ..password_behavior()
    })
    .await;
    let err = fx.run("echo a").await.unwrap_err();
    assert!(matches!(err, SshError::ChannelRequestRefused("exec")));

    fx.wait_closed(1).await;
    fx.wait_no_channels().await;
}

#[tokio::test]
async fn a_fifth_concurrent_run_is_busy() {
    let fx = fixture(password_behavior()).await;
    let runs: Vec<_> = (0..4)
        .map(|_| {
            let capture = fx.capture.clone();
            tokio::spawn(async move { capture.run("hang", None, limits()).await })
        })
        .collect();
    bounded(async {
        while fx.server.log_with("exec:hang").len() < 4 {
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    })
    .await;

    let err = fx.capture.run("hang", None, limits()).await.unwrap_err();
    assert!(matches!(err, SshError::ExecBusy));

    for run in runs {
        run.abort();
    }
    fx.wait_closed(4).await;
    fx.wait_no_channels().await;
    // The slots are free again.
    assert_eq!(fx.run("echo again").await.unwrap().stdout, b"again\n");
}

#[tokio::test]
async fn input_reaches_stdin_and_stays_out_of_debug_output() {
    let fx = fixture(password_behavior()).await;
    let out = bounded(fx.capture.run("readline", Some(b"pw-7f3a\n"), limits()))
        .await
        .unwrap();
    assert_eq!(out.stdout, b"pw-7f3a\n");
    assert_eq!(out.exit_status, Some(0));
    assert!(!format!("{out:?}").contains("pw-7f3a"));

    let limits = ExecLimits {
        timeout: Duration::from_millis(200),
        ..limits()
    };
    let err = bounded(fx.capture.run("hang", Some(b"pw-7f3a\n"), limits))
        .await
        .unwrap_err();
    assert!(!format!("{err:?}").contains("pw-7f3a"));
    assert!(!format!("{err}").contains("pw-7f3a"));
}
