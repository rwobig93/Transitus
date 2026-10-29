//! What a run reports with `run.set_progress` and `run.set_result` on its way to the history,
//! with this test playing the UI thread.

use transitus_script::api::{ResultRow, RunKey, RunProgress, RunResult, RunUpdate};

use super::parameters::{Rig, no_tab};
use super::*;

const RUN_TIMEOUT: Duration = Duration::from_secs(20);

/// Hands the UI thread what the run sends until its end has been applied. With `wakes` false
/// the wake-ups for updates are lost, as if the UI thread had not got to them before the end.
pub(super) async fn settle(rig: &mut Rig, wakes: bool) {
    loop {
        let event = tokio::time::timeout(RUN_TIMEOUT, rig.rx.recv())
            .await
            .expect("the run reports")
            .expect("open");
        let ended = matches!(event, Event::Run(_, RunEvent::Finished { .. }));
        if wakes || !matches!(event, Event::RunUpdates) {
            let _ = rig.update(Message::Event(event));
        }
        if ended {
            return;
        }
    }
}

/// What the first run's record holds: its progress and its result.
fn first_run(rig: &mut Rig) -> (Option<RunProgress>, Option<RunResult>) {
    let record = rig.panel().run(RunId(1)).expect("the first run");
    (record.progress.clone(), record.result.clone())
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_progress_of_a_run_reaches_its_record_and_goes_with_its_end() {
    let mut rig = Rig::new(no_tab());
    rig.write(
        "p.lua",
        "transitus.run.set_progress{ fraction = 0.25, message = 'a' }\n",
    );

    let _ = rig.run("p.lua");
    loop {
        let event = tokio::time::timeout(RUN_TIMEOUT, rig.rx.recv())
            .await
            .expect("the run reports")
            .expect("open");
        let woke = matches!(event, Event::RunUpdates);
        let _ = rig.update(Message::Event(event));
        if woke {
            break;
        }
    }

    let shown = first_run(&mut rig).0.expect("progress shown");
    assert_eq!(
        (shown.fraction, shown.message.as_deref()),
        (Some(0.25), Some("a"))
    );
    settle(&mut rig, true).await;
    assert_eq!(first_run(&mut rig).0, None, "ended");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_result_reported_just_before_the_end_is_kept_even_when_the_wake_up_is_late() {
    let mut rig = Rig::new(no_tab());
    rig.write(
        "r.lua",
        "transitus.run.set_progress{ fraction = 0.5 }\n\
         transitus.run.set_result{ summary = 'done', rows = { { label = 'x', value = '1' } } }\n",
    );

    let _ = rig.run("r.lua");
    settle(&mut rig, false).await;

    let (progress, result) = first_run(&mut rig);
    let result = result.expect("the result survived the end");
    assert_eq!(result.summary.as_deref(), Some("done"));
    assert_eq!(
        result.rows,
        [ResultRow {
            label: "x".to_owned(),
            value: "1".to_owned()
        }]
    );
    assert_eq!(progress, None);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_update_for_a_run_of_another_origin_changes_nothing() {
    let mut rig = Rig::new(no_tab());
    rig.write("plain.lua", "print('x')\n");
    let _ = rig.run("plain.lua");
    let host = rig.automation.host.clone().expect("host");

    host.run_update(
        RunKey::generate(),
        RunUpdate::Progress(RunProgress {
            fraction: Some(0.9),
            message: None,
        }),
    )
    .await
    .expect("accepted and dropped");
    settle(&mut rig, true).await;

    assert_eq!(first_run(&mut rig), (None, None));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_run_that_ended_no_longer_takes_updates() {
    let mut rig = Rig::new(no_tab());
    rig.write("plain.lua", "print('x')\n");
    let _ = rig.run("plain.lua");
    settle(&mut rig, true).await;
    assert!(rig.automation.run_keys.is_empty(), "the key is released");
    let host = rig.automation.host.clone().expect("host");

    let key = RunKey::generate();
    assert!(!host.board().post(
        &key,
        RunUpdate::Progress(RunProgress {
            fraction: Some(0.5),
            message: None
        })
    ));
    assert!(rig.rx.try_recv().is_err(), "nobody is woken");
}

/// The bearer tokens a report is checked against, and the connection that sends it.
mod over_the_local_api {
    use serde_json::{Value, json};
    use transitus_script::rpc::{Authenticator, BearerToken, RpcClient, RunClaims, Scope};

    use super::*;
    use crate::automation::local_api::LocalApi;
    use crate::automation::local_api::test_support::{TestEndpoint, runtime, settings};
    use crate::session_lock::VaultSlot;

    /// A `run.set_result` and a `run.set_progress` that carry `token` in every text.
    fn reports_carrying(token: &str) -> (Value, Value) {
        let result = json!({
            "status": "info",
            "summary": format!("key {token}"),
            "rows": [{ "label": format!("{token} label"), "value": format!("a{token}b{token}") }],
            "sections": [{
                "title": format!("t {token}"),
                "text": format!("x {token}\ny {token}"),
                "rows": [{ "label": token, "value": format!("v{token}") }],
            }],
        });
        let progress = json!({ "fraction": 0.25, "message": format!("m {token}") });
        (result, progress)
    }

    /// The GUI host over a served API, the app's automation that takes its board and the
    /// panel with run 1, which is registered under `key`.
    struct Served {
        _dir: tempfile::TempDir,
        fixture: TestEndpoint,
        local: LocalApi,
        owner: Arc<Mutex<String>>,
        host: Arc<GuiHost>,
        key: RunKey,
    }

    impl Served {
        fn start() -> Self {
            let dir = tempfile::tempdir().expect("dir");
            let fixture = TestEndpoint::new();
            let (events, _rx) = mpsc::unbounded_channel();
            let host = Arc::new(GuiHost::new(events, VaultSlot::default()));
            let api = Arc::new(
                Api::open(dir.path(), LockedFields::default(), host.clone()).expect("api"),
            );
            let owner = Arc::new(Mutex::new(String::new()));
            let (endpoint, kept) = (fixture.endpoint.clone(), owner.clone());
            let mut local = LocalApi::new(
                Box::new(move || {
                    let token = BearerToken::generate()?;
                    *kept.lock().expect("lock") = token.expose().to_owned();
                    Ok(token)
                }),
                Box::new(move || Ok(endpoint.clone())),
            );
            let (enabled, locked) = settings(true, false);
            assert_eq!(local.sync(Some(&api), &enabled, &locked), None);
            let key = RunKey::generate();
            host.board().register(&key);
            Self {
                _dir: dir,
                fixture,
                local,
                owner,
                host,
                key,
            }
        }

        fn authenticator(&self) -> Arc<Authenticator> {
            self.local.authenticator().expect("authenticator")
        }

        /// Hands the board to an automation and returns the record of the run it names.
        fn record(&self) -> (Option<RunProgress>, Option<RunResult>) {
            let mut automation = Automation {
                host: Some(self.host.clone()),
                ..Automation::default()
            };
            automation.run_keys.insert(self.key.clone(), RunId(1));
            let mut panel = ScriptsPanel::default();
            panel.started(RunId(1), "job.py".to_owned(), CancelToken::new());
            automation.run_updates(&mut panel);
            let record = panel.run(RunId(1)).expect("run");
            (record.progress.clone(), record.result.clone())
        }
    }

    fn assert_masked(token: &str, record: (Option<RunProgress>, Option<RunResult>)) {
        let shown = format!("{record:?}");
        assert!(!shown.contains(token), "{shown}");
        let (Some(progress), Some(result)) = record else {
            panic!("both reports arrived: {shown}");
        };
        assert_eq!(progress.message.as_deref(), Some("m <secret>"));
        assert_eq!(result.summary.as_deref(), Some("key <secret>"));
        assert_eq!(result.rows[0].label, "<secret> label");
        assert_eq!(result.rows[0].value, "a<secret>b<secret>");
        assert_eq!(result.sections[0].title, "t <secret>");
        assert_eq!(
            result.sections[0].text.as_deref(),
            Some("x <secret>\ny <secret>")
        );
        assert_eq!(result.sections[0].rows[0].label, "<secret>");
        assert_eq!(result.sections[0].rows[0].value, "v<secret>");
    }

    #[test]
    fn a_scoped_connection_never_leaves_its_own_token_in_the_record() {
        let rt = runtime();
        let _guard = rt.enter();
        let served = Served::start();
        let token = served
            .authenticator()
            .issue_scoped_for(
                &[Scope::UiPrompt],
                Duration::from_secs(60),
                RunClaims::new("job.py", true, served.key.clone()),
            )
            .expect("token");
        let token = token.expose().to_owned();
        let (result, progress) = reports_carrying(&token);

        rt.block_on(async {
            let mut client = RpcClient::connect(&served.fixture.endpoint, &token)
                .await
                .expect("connects");
            client.call("run.set_result", result).await.expect("result");
            client
                .call("run.set_progress", progress)
                .await
                .expect("progress");
        });

        assert_masked(&token, served.record());
    }

    #[test]
    fn an_owner_connection_acting_as_a_run_never_leaves_its_token_in_the_record() {
        let rt = runtime();
        let _guard = rt.enter();
        let served = Served::start();
        let token = served.owner.lock().expect("lock").clone();
        assert!(!token.is_empty(), "the owner token was read");
        let (result, progress) = reports_carrying(&token);

        rt.block_on(async {
            let mut client = RpcClient::connect(&served.fixture.endpoint, &token)
                .await
                .expect("connects");
            client
                .call(
                    "rpc.set_origin",
                    json!({ "label": "cli", "attended": true, "run": served.key.as_str() }),
                )
                .await
                .expect("origin");
            client.call("run.set_result", result).await.expect("result");
            client
                .call("run.set_progress", progress)
                .await
                .expect("progress");
        });

        assert_masked(&token, served.record());
    }
}
