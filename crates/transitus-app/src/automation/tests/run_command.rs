//! `tabs.run_command` through the API and [`GuiHost`], with this test playing the UI thread:
//! exec on SSH tabs against the in-process SSH server, shell mode against its scripted shell
//! and against a scripted remote behind a Telnet tab's recording transport; local shell tabs
//! against a fake pseudo terminal.

use serde_json::{Value, json};
use tokio::task::JoinHandle;
use transitus_core::logging::Secret;
use transitus_local::fake::FakePty;
use transitus_script::api::{
    CallOrigin, CommandMode, CommandOutput, CompletedBy, LocalShellAccess, NoParams, Request,
    RunCommandParams, RunCommandRequest, RunKey, RunMode, SecretInput, SecretValue,
    ShellCompletion, ShellOptions, TabAccess, TabInfo,
};

use super::*;
use crate::session::test_support::SshServer;

const SECRET: &str = "hunter2-38-14";
const TIMEOUT: Duration = Duration::from_secs(20);

/// Plays the UI thread for API calls running on other tasks: answers their host calls and
/// delivers the sessions' pump events.
struct Ui {
    h: Harness,
    rx: mpsc::UnboundedReceiver<Event>,
    rdp: RdpSessions,
    api: Arc<Api>,
    /// Host calls answered so far.
    answered: usize,
}

impl Ui {
    fn new(h: Harness) -> Self {
        let (events, rx) = mpsc::unbounded_channel();
        let api = Api::open(
            h.dir.path(),
            LockedFields::default(),
            Arc::new(GuiHost::new(events, VaultSlot::default())),
        )
        .expect("api");
        Self {
            h,
            rx,
            rdp: RdpSessions::default(),
            api: Arc::new(api),
            answered: 0,
        }
    }

    fn step(&mut self) {
        self.answer_calls();
        self.h.pump();
    }

    /// Answers the waiting calls without taking new output of the tabs.
    fn answer_calls(&mut self) {
        while let Ok(event) = self.rx.try_recv() {
            if let Event::Host(call) = event {
                call.answer(&mut Live {
                    sessions: &mut self.h.sessions,
                    rdp: &mut self.rdp,
                    windows: &mut self.h.windows,
                    data_dir: None,
                    holds: TabHolds::default(),
                });
                self.answered += 1;
            }
        }
    }

    /// Steps until `done` holds.
    async fn until(&mut self, mut done: impl FnMut(&mut Self) -> bool) {
        bounded(async {
            loop {
                self.step();
                if done(self) {
                    return;
                }
                tokio::time::sleep(Duration::from_millis(2)).await;
            }
        })
        .await;
    }

    /// Steps until `task` finished and returns its result.
    async fn finish<T>(&mut self, task: JoinHandle<T>) -> T {
        self.until(|_| task.is_finished()).await;
        task.await.expect("the call task")
    }

    /// Starts `params` as a call of `origin` on a task of its own.
    fn start(
        &self,
        params: RunCommandParams,
        origin: CallOrigin,
    ) -> JoinHandle<Result<Value, ApiError>> {
        let request = Request::RunCommand(RunCommandRequest::try_from(params).expect("valid"));
        self.call(request, origin)
    }

    /// Starts `request` as a call of `origin` on a task of its own.
    fn call(&self, request: Request, origin: CallOrigin) -> JoinHandle<Result<Value, ApiError>> {
        let api = self.api.clone();
        tokio::spawn(async move { api.call_as(request, &origin, &CancelToken::new()).await })
    }

    /// Runs `params` for an attended caller and returns the output.
    async fn run(&mut self, params: RunCommandParams) -> Result<CommandOutput, ApiError> {
        let task = self.start(params, CallOrigin::new("run.lua", true));
        self.finish(task)
            .await
            .map(|value| serde_json::from_value(value).expect("output"))
    }

    fn screen(&mut self, tab: TabId) -> String {
        let terminal = self.h.windows.terminal_mut(tab).expect("terminal");
        let grid = terminal.parser().grid();
        grid.visible_rows()
            .map(|row| row.text())
            .collect::<Vec<_>>()
            .join("\n")
    }

    /// Steps until the tab is connected and its screen ends with `ready`.
    async fn ready(&mut self, tab: TabId, ready: &str) {
        self.until(|ui| {
            ui.h.sessions.is_connected(tab) && ui.screen(tab).trim_end().ends_with(ready.trim_end())
        })
        .await;
    }

    /// A run of script `run.lua` that holds `secret` behind a handle, with the handle.
    fn secret_run(&self, secret: &str) -> (CallOrigin, String) {
        let run = RunKey::generate();
        let handles = self
            .api
            .secrets()
            .keep(&run, vec![SecretValue::new(Secret::new(secret.to_owned()))])
            .expect("kept");
        (
            CallOrigin::new("run.lua", true).with_run(run),
            handles[0].expose_id().to_owned(),
        )
    }
}

fn command(tab: TabId, command: &str) -> RunCommandParams {
    RunCommandParams::new(api::TabId(tab.get()), command, TIMEOUT)
}

fn shell(tab: TabId, text: &str, completion: ShellCompletion) -> RunCommandParams {
    let mut params = command(tab, text);
    params.mode = RunMode::Shell;
    params.shell = Some(ShellOptions {
        completion,
        prompt: None,
        idle_ms: (completion == ShellCompletion::Idle).then_some(200),
    });
    params
}

/// A UI with one connected SSH tab on `server`, its greeting on screen.
async fn ssh_tab(server: &SshServer, ready: &str) -> (Ui, TabId) {
    let mut ui = Ui::new(Harness::system(server));
    let spec = ConnectSpec::quick(
        &QuickConnect {
            protocol: QuickProtocol::Ssh,
            username: Some("alice".into()),
            host: "127.0.0.1".into(),
            port: server.addr.port(),
            port_typed: true,
        },
        &crate::session::spec::no_profiles(),
        &ProxyMode::System,
    )
    .expect("spec");
    let h = &mut ui.h;
    let _ = h
        .sessions
        .connect_spec(spec, None, &h.effective, &h.locked, &mut h.windows);
    let tab = h.sessions.tabs().next().expect("tab");
    ui.ready(tab, ready).await;
    (ui, tab)
}

/// A UI with one connected Telnet tab whose remote is a [`ScriptedShell`] (on each of
/// `transports`, one per connection), its prompt on screen.
async fn telnet_tab(transports: &[RecordingTransport]) -> (Ui, TabId) {
    let h = Harness::new(OneTransport(Mutex::new(
        transports.iter().cloned().collect(),
    )));
    telnet_tab_in(Ui::new(h), None).await
}

/// [`telnet_tab`] in `ui`, opened as saved session `saved` when given.
async fn telnet_tab_in(mut ui: Ui, saved: Option<transitus_core::model::SessionId>) -> (Ui, TabId) {
    let mut spec = ConnectSpec::quick(
        &QuickConnect {
            protocol: QuickProtocol::Telnet,
            username: None,
            host: "core-sw1".into(),
            port: 23,
            port_typed: true,
        },
        &crate::session::spec::no_profiles(),
        &ProxyMode::System,
    )
    .expect("spec");
    if let Some(id) = saved {
        spec.key = crate::session::spec::SessionKey::Saved(id);
    }
    let h = &mut ui.h;
    let _ = h
        .sessions
        .connect_spec(spec, None, &h.effective, &h.locked, &mut h.windows);
    let tab = h.sessions.tabs().next().expect("tab");
    ui.ready(tab, "$").await;
    (ui, tab)
}

fn occurrences(haystack: &[u8], needle: &[u8]) -> usize {
    haystack
        .windows(needle.len())
        .filter(|window| *window == needle)
        .count()
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn exec_returns_both_streams_and_the_status_and_leaves_the_terminal_alone() {
    let server = SshServer::start().await;
    let (mut ui, tab) = ssh_tab(&server, "welcome").await;
    let before = ui.screen(tab);

    let both = ui.run(command(tab, "both")).await.expect("both");
    let echoed = ui.run(command(tab, "echo hi")).await.expect("echo");
    let refused = ui
        .run(command(tab, "not-served"))
        .await
        .expect_err("refused");
    let mut raw = command(tab, "echo hi");
    raw.mode = RunMode::Exec;
    raw.strip_ansi = false;
    let raw = ui.run(raw).await.expect("raw");

    assert_eq!(both.mode, CommandMode::Exec);
    assert_eq!(both.stdout, "out\n");
    assert_eq!(both.stderr, "err\n");
    assert_eq!(both.exit_status, Some(3));
    assert_eq!(both.signal, None);
    assert!(!both.truncated);
    assert_eq!(both.completed_by, CompletedBy::Exit);
    assert_eq!(echoed.stdout, "hi\n");
    assert_eq!(echoed.exit_status, Some(0));
    assert_eq!(raw.stdout, "hi\n");
    assert_eq!(refused.kind, ErrorKind::Unavailable);
    assert_eq!(
        refused.message,
        "the server refused the exec request; use mode shell"
    );
    assert!(server.log().iter().any(|entry| entry == "exec:both"));
    ui.step();
    assert_eq!(ui.screen(tab), before, "nothing was typed into the tab");
}

/// A tab's exec helper allows four runs at once; a fifth is refused at once and the slots come
/// back when the runs end.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_fifth_concurrent_exec_run_is_unavailable() {
    let server = SshServer::start().await;
    let (mut ui, tab) = ssh_tab(&server, "welcome").await;
    let hanging: Vec<_> = (0..4)
        .map(|_| ui.start(command(tab, "hang"), CallOrigin::new("run.lua", true)))
        .collect();
    ui.until(|_| {
        server
            .log()
            .iter()
            .filter(|entry| *entry == "exec:hang")
            .count()
            == 4
    })
    .await;

    let fifth = ui.run(command(tab, "echo late")).await;
    for run in &hanging {
        run.abort();
    }
    for run in hanging {
        let _ = run.await;
    }
    let after = ui.run(command(tab, "echo again")).await;

    let fifth = fifth.expect_err("busy");
    assert_eq!(fifth.kind, ErrorKind::Unavailable);
    assert_eq!(fifth.message, "too many commands running on this tab");
    assert_eq!(after.expect("a slot is free again").stdout, "again\n");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn exec_writes_the_secret_to_stdin_and_hides_it_in_the_output() {
    let server = SshServer::start().await;
    let (mut ui, tab) = ssh_tab(&server, "welcome").await;
    let (origin, handle) = ui.secret_run(SECRET);
    let mut params = command(tab, "readline");
    params.secret_input = Some(SecretInput {
        handle,
        prompt: "assword".into(),
    });

    let task = ui.start(params, origin);
    let output: CommandOutput =
        serde_json::from_value(ui.finish(task).await.expect("ran")).expect("output");

    assert_eq!(output.mode, CommandMode::Exec);
    assert_eq!(
        output.stdout, "<secret>\n",
        "the secret and its newline arrived"
    );
    assert_eq!(output.exit_status, Some(0));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn shell_mode_on_ssh_returns_the_output_without_echo_or_prompt() {
    let server = SshServer::start_scripted().await;
    let (mut ui, tab) = ssh_tab(&server, "$").await;

    let mut prompt = command(tab, "echo hello");
    prompt.mode = RunMode::Shell;
    let prompt = ui.run(prompt).await.expect("prompt");
    let ok = ui
        .run(shell(tab, "echo ok", ShellCompletion::Marker))
        .await
        .expect("marker 0");
    let failed = ui
        .run(shell(tab, "exit 3", ShellCompletion::Marker))
        .await
        .expect("marker 3");
    let idle = ui
        .run(shell(tab, "hold", ShellCompletion::Idle))
        .await
        .expect("idle");

    assert_eq!(prompt.mode, CommandMode::Shell);
    assert_eq!(prompt.stdout, "hello");
    assert_eq!(prompt.stderr, "");
    assert_eq!(prompt.exit_status, None);
    assert_eq!(prompt.completed_by, CompletedBy::Prompt);
    assert_eq!(ok.stdout, "ok");
    assert_eq!(ok.exit_status, Some(0));
    assert_eq!(ok.completed_by, CompletedBy::Marker);
    assert_eq!(failed.stdout, "");
    assert_eq!(failed.exit_status, Some(3));
    assert_eq!(idle.stdout, "partial");
    assert_eq!(idle.completed_by, CompletedBy::Idle);
    assert!(!ui.h.sessions.capturing(tab), "every capture went");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn auto_types_into_a_telnet_tab_and_exec_is_refused_there() {
    let transport = RecordingTransport::new();
    let remote = transport.serve_shell();
    let (mut ui, tab) = telnet_tab(std::slice::from_ref(&transport)).await;

    let auto = ui.run(command(tab, "echo hi")).await.expect("auto");
    let mut exec = command(tab, "echo hi");
    exec.mode = RunMode::Exec;
    let exec = ui.run(exec).await.expect_err("exec");
    remote.abort();

    assert_eq!(auto.mode, CommandMode::Shell);
    assert_eq!(auto.stdout, "hi");
    assert_eq!(auto.completed_by, CompletedBy::Prompt);
    assert_eq!(exec.kind, ErrorKind::InvalidRequest);
    assert_eq!(exec.message, "exec needs an SSH tab");
    assert_eq!(
        occurrences(&transport.written(), b"echo hi"),
        1,
        "only the shell run typed"
    );
}

/// One shell-mode command per tab: a second is refused while the first runs, and dropping the
/// first call (as a timeout or cancel does) takes its capture away.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_second_shell_run_is_refused_and_a_dropped_run_leaves_no_capture() {
    let transport = RecordingTransport::new();
    let remote = transport.serve_shell();
    let (mut ui, tab) = telnet_tab(std::slice::from_ref(&transport)).await;
    let mut hold = command(tab, "hold");
    hold.mode = RunMode::Shell;
    let first = ui.start(hold, CallOrigin::new("run.lua", true));
    ui.until(|ui| ui.h.sessions.capturing(tab)).await;
    // The grid holds all of `hold`'s output: no prompt on the cursor row to learn, yet the
    // second run is refused as busy and not for the missing prompt.
    ui.until(|ui| ui.screen(tab).contains("partial")).await;

    let second = ui.run(command(tab, "echo late")).await;
    first.abort();
    let _ = first.await;
    ui.until(|ui| !ui.h.sessions.capturing(tab)).await;
    // `hold` left no prompt on the cursor row to learn, so the marker tells the end.
    let after = ui
        .run(shell(tab, "echo again", ShellCompletion::Marker))
        .await;
    remote.abort();

    let second = second.expect_err("busy");
    assert_eq!(second.kind, ErrorKind::Unavailable);
    assert_eq!(
        second.message,
        "another command is already running on this tab"
    );
    assert_eq!(
        occurrences(&transport.written(), b"echo late"),
        0,
        "nothing typed"
    );
    assert_eq!(after.expect("the tab is free again").stdout, "again");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_reconnect_during_a_shell_run_loses_it() {
    let (first, second) = (RecordingTransport::new(), RecordingTransport::new());
    let remote = first.serve_shell();
    let (mut ui, tab) = telnet_tab(&[first.clone(), second.clone()]).await;
    let mut hold = command(tab, "hold");
    hold.mode = RunMode::Shell;
    let run = ui.start(hold, CallOrigin::new("run.lua", true));
    ui.until(|ui| ui.h.sessions.capturing(tab)).await;

    let h = &mut ui.h;
    let _ = h
        .sessions
        .reconnect(tab, &h.effective, &h.locked, &mut h.windows);
    let lost = ui.finish(run).await.expect_err("lost");
    remote.abort();

    assert_eq!(lost.kind, ErrorKind::Unavailable);
    assert_eq!(lost.message, "the connection was lost");
    assert!(!ui.h.sessions.capturing(tab));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn display_file_and_disconnected_tabs_are_refused() {
    let transport = RecordingTransport::new();
    let remote = transport.serve_shell();
    let (mut ui, tab) = telnet_tab(std::slice::from_ref(&transport)).await;
    let main = ui.h.windows.main_window();
    let workspace = ui.h.windows.workspace_mut(main).expect("main workspace");
    let display = workspace.open_content(
        "desk",
        None,
        Content::RemoteDisplay(Box::new(RemoteDisplay::blank())),
    );
    let files = workspace.open_content(
        "files",
        None,
        Content::Files(Box::new(crate::files::FilesTab::new(
            "alice@files:22",
            "SFTP",
            Arc::new(crate::file_browser::OsFs),
            None,
        ))),
    );

    let display = ui
        .run(command(display, "uptime"))
        .await
        .expect_err("display");
    let files = ui.run(command(files, "uptime")).await.expect_err("files");
    ui.h.sessions.disconnect(tab);
    let disconnected = ui.run(command(tab, "uptime")).await.expect_err("down");
    remote.abort();

    assert_eq!(display.kind, ErrorKind::InvalidRequest);
    assert!(
        display.message.contains("remote display"),
        "{}",
        display.message
    );
    assert_eq!(files.kind, ErrorKind::InvalidRequest);
    assert!(files.message.contains("file-manager"), "{}", files.message);
    assert_eq!(disconnected.kind, ErrorKind::Unavailable);
    assert_eq!(disconnected.message, "the tab is not connected");
}

/// A run bound to one tab cannot run a command on another: the API refuses the call before
/// the host sees it.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_run_bound_to_one_tab_never_reaches_the_host_for_another() {
    let transport = RecordingTransport::new();
    let remote = transport.serve_shell();
    let (mut ui, tab) = telnet_tab(std::slice::from_ref(&transport)).await;
    let other = api::TabId(tab.get() + 1000);
    let origin =
        CallOrigin::new("run.lua", true).with_tab_access(TabAccess::Bound(api::TabId(tab.get())));
    let before = ui.answered;

    let task = ui.start(RunCommandParams::new(other, "echo hi", TIMEOUT), origin);
    let refused = ui.finish(task).await.expect_err("refused");
    remote.abort();

    assert_eq!(refused.kind, ErrorKind::TabOutOfScope);
    assert_eq!(ui.answered, before, "no host call");
    assert_eq!(occurrences(&transport.written(), b"echo hi"), 0);
}

/// The secret is typed once, after its question shows; it never appears in the output, and
/// neither the secret nor a command or its output reaches the log.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn shell_mode_types_the_secret_once_after_its_question() {
    // Used by this test only, so no other test's logging can contain them.
    const LOGGED_SECRET: &str = "Tr0ub4dor-38-14-log";
    const LOGGED_TEXT: &str = "never-logged-38-14";
    let capture = crate::session_lock::tests::Capture::global();
    let transport = RecordingTransport::new();
    let remote = transport.serve_shell();
    let (mut ui, tab) = telnet_tab(std::slice::from_ref(&transport)).await;
    let (origin, handle) = ui.secret_run(LOGGED_SECRET);
    let mut params = command(tab, "ask");
    params.secret_input = Some(SecretInput {
        handle,
        prompt: "^Password: $".into(),
    });

    let task = ui.start(params, origin);
    let output: CommandOutput =
        serde_json::from_value(ui.finish(task).await.expect("ran")).expect("output");
    let written = transport.written();
    let echoed = ui
        .run(command(tab, &format!("echo {LOGGED_TEXT}")))
        .await
        .expect("echo");
    remote.abort();

    assert_eq!(output.mode, CommandMode::Shell);
    assert_eq!(
        output.stdout,
        format!("Password: \ngot {} bytes", LOGGED_SECRET.len())
    );
    assert_eq!(output.completed_by, CompletedBy::Prompt);
    assert_eq!(
        occurrences(&written, LOGGED_SECRET.as_bytes()),
        1,
        "typed once"
    );
    assert!(
        written.ends_with(format!("ask\r{LOGGED_SECRET}\r").as_bytes()),
        "typed after the command, with Enter"
    );
    assert_eq!(echoed.stdout, LOGGED_TEXT);
    let logged = capture.logged();
    assert!(!logged.contains(LOGGED_SECRET), "the secret is not logged");
    assert!(
        !logged.contains(LOGGED_TEXT),
        "commands and output are not logged"
    );
    assert!(logged.contains("a script ran a command on a tab"));
}

/// A program that asks again after the secret was typed refused it: the call ends at once, the
/// program gets Ctrl-C and the secret was typed only the one time.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_program_that_asks_for_the_secret_again_refuses_it_and_is_interrupted() {
    let transport = RecordingTransport::new();
    let remote = transport.serve_shell();
    let (mut ui, tab) = telnet_tab(std::slice::from_ref(&transport)).await;
    let (origin, handle) = ui.secret_run(SECRET);
    let mut params = command(tab, "ask-refuse");
    params.secret_input = Some(SecretInput {
        handle,
        prompt: "^Password: $".into(),
    });

    let task = ui.start(params, origin);
    let refused = ui.finish(task).await.expect_err("refused");
    // The call ends before the Ctrl-C reaches the remote, and the next run learns its prompt
    // from the cursor row: wait until the shell has answered the Ctrl-C with its prompt.
    ui.until(|ui| {
        let screen = ui.screen(tab);
        let screen = screen.trim_end();
        screen.ends_with('$') && screen.contains("^C")
    })
    .await;
    let written = transport.written();
    let after = ui.run(command(tab, "echo again")).await;
    remote.abort();

    assert_eq!(refused.kind, ErrorKind::PermissionDenied);
    assert_eq!(
        refused.message,
        "the program asked for the secret again, so it was not accepted"
    );
    assert_eq!(occurrences(&written, SECRET.as_bytes()), 1, "typed once");
    assert!(
        written.ends_with(format!("ask-refuse\r{SECRET}\r\x03").as_bytes()),
        "Ctrl-C right after the secret"
    );
    assert_eq!(after.expect("the tab is free again").stdout, "again");
}

/// Right after a refusal the tab is still busy: a command started now would learn the
/// question as its prompt. Once the shell answers the Ctrl-C with its prompt, the tab is free.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_tab_stays_busy_after_a_refused_secret_until_the_prompt_returns() {
    let transport = RecordingTransport::new();
    let remote = transport.serve_shell();
    let (mut ui, tab) = telnet_tab(std::slice::from_ref(&transport)).await;
    let (origin, handle) = ui.secret_run(SECRET);
    let mut params = command(tab, "ask-refuse");
    params.secret_input = Some(SecretInput {
        handle,
        prompt: "^Password: $".into(),
    });

    let task = ui.start(params, origin);
    // Checked before new output is taken: the prompt may already be on its way back.
    bounded(async {
        loop {
            ui.answer_calls();
            if ui.h.sessions.recovering(tab) {
                return;
            }
            ui.h.pump();
            tokio::time::sleep(Duration::from_millis(2)).await;
        }
    })
    .await;
    let right_after = ui.h.sessions.check_capture_free(tab);
    ui.finish(task).await.expect_err("refused");
    ui.until(|ui| {
        let screen = ui.screen(tab);
        let screen = screen.trim_end();
        screen.ends_with('$') && screen.contains("^C")
    })
    .await;
    let after = ui.run(command(tab, "echo again")).await;
    remote.abort();

    assert_eq!(
        right_after,
        Err(crate::session::command::CaptureRefusal::Busy)
    );
    assert_eq!(after.expect("the tab is free again").stdout, "again");
}

/// A remote that echoes the secret back gets `<secret>` in the output instead.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_secret_the_remote_echoes_is_hidden_in_the_output() {
    let server = SshServer::start_scripted().await;
    let (mut ui, tab) = ssh_tab(&server, "$").await;
    let (origin, handle) = ui.secret_run(SECRET);
    let mut params = command(tab, "ask-echo");
    params.mode = RunMode::Shell;
    params.secret_input = Some(SecretInput {
        handle,
        prompt: "^Password: $".into(),
    });

    let task = ui.start(params, origin);
    let output: CommandOutput =
        serde_json::from_value(ui.finish(task).await.expect("ran")).expect("output");

    assert_eq!(
        output.stdout,
        format!("Password: <secret>\ngot {} bytes", SECRET.len())
    );
    assert!(!output.stdout.contains(SECRET));
    assert_eq!(output.completed_by, CompletedBy::Prompt);
}

/// A UI with one connected local shell tab on `pty`, its prompt on screen.
async fn local_tab(pty: &FakePty) -> (Ui, TabId) {
    pty.script(b"user@host:~$ ");
    let mut ui = Ui::new(Harness::local_shell(pty));
    let spec = ConnectSpec::quick(
        &QuickConnect {
            protocol: QuickProtocol::LocalShell,
            username: None,
            host: "localhost".into(),
            port: 0,
            port_typed: false,
        },
        &crate::session::spec::no_profiles(),
        &ProxyMode::System,
    )
    .expect("spec");
    let h = &mut ui.h;
    let _ = h
        .sessions
        .connect_spec(spec, None, &h.effective, &h.locked, &mut h.windows);
    let tab = h.sessions.tabs().next().expect("tab");
    ui.ready(tab, "$").await;
    (ui, tab)
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_local_shell_tab_is_listed_as_one_and_refuses_exec() {
    let pty = FakePty::new();
    let (mut ui, tab) = local_tab(&pty).await;

    let task = ui.call(Request::ListTabs(NoParams {}), CallOrigin::anonymous());
    let listed: Vec<TabInfo> =
        serde_json::from_value(ui.finish(task).await.expect("listed")).expect("tabs");
    let mut exec = command(tab, "id");
    exec.mode = RunMode::Exec;
    let exec = ui.run(exec).await.expect_err("exec");

    assert_eq!(listed.len(), 1);
    assert!(listed[0].local_shell && listed[0].kind == TabKind::Terminal);
    assert_eq!(exec.kind, ErrorKind::InvalidRequest);
    assert_eq!(exec.message, "exec needs an SSH tab");
    assert!(pty.input().is_empty(), "nothing was typed");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn typing_into_a_local_shell_tab_needs_tabs_local() {
    let pty = FakePty::new();
    let (mut ui, tab) = local_tab(&pty).await;
    let refused = CallOrigin::new("run.lua", false).with_local_shells(LocalShellAccess::Refused);
    let allowed = CallOrigin::new("run.lua", false);
    let send = || {
        Request::from_json(
            "tabs.send_text",
            json!({ "tab": tab.get(), "text": "id\r" }),
        )
        .expect("request")
    };
    let broadcast = || {
        Request::from_json(
            "broadcast.send",
            json!({ "target": { "kind": "all_tabs_in_window" }, "text": "ls\r" }),
        )
        .expect("request")
    };

    let task = ui.call(send(), refused.clone());
    let sent = ui.finish(task).await.expect_err("send refused");
    let task = ui.call(broadcast(), refused);
    let broadcast_refused = ui.finish(task).await.expect_err("broadcast refused");
    assert!(pty.input().is_empty(), "nothing reached the shell");
    let task = ui.call(send(), allowed.clone());
    ui.finish(task).await.expect("sent");
    let task = ui.call(broadcast(), allowed);
    let reached = ui.finish(task).await.expect("broadcast");

    for err in [sent, broadcast_refused] {
        assert_eq!(err.kind, ErrorKind::TabOutOfScope, "{err}");
        assert!(err.message.contains("`tabs:local`"), "{err}");
    }
    assert_eq!(reached, json!({ "tabs": [tab.get()] }));
    ui.until(|_| pty.input() == b"id\rls\r").await;
}

/// A saved session that blocks scripts from reading its tab: every read through the API and
/// the GUI host is refused and the command is never typed, input still goes through, and
/// lifting the block in the saved session applies to the open tab at once.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_session_that_blocks_script_reads_keeps_its_tab_text_from_the_api() {
    let transport = RecordingTransport::new();
    let remote = transport.serve_shell();
    let ui = Ui::new(Harness::new(OneTransport(Mutex::new(
        std::iter::once(transport.clone()).collect(),
    ))));
    let created = ui
        .api
        .call(
            Request::from_json(
                "sessions.create",
                json!({
                    "name": "core-sw1",
                    "protocol": { "protocol": "Telnet", "host": "core-sw1" },
                    "scripts_read_blocked": true,
                }),
            )
            .expect("request"),
            &CancelToken::new(),
        )
        .await
        .expect("create");
    let id = serde_json::from_value(created["id"].clone()).expect("id");
    let (mut ui, tab) = telnet_tab_in(ui, Some(id)).await;
    let request = |method: &str, params: Value| Request::from_json(method, params).expect(method);
    let tab_id = tab.get();
    let reads = [
        request("tabs.read_screen", json!({ "tab": tab_id })),
        request("tabs.read_scrollback", json!({ "tab": tab_id, "lines": 5 })),
        request("tabs.read_text", json!({ "tab": tab_id })),
        request(
            "tabs.wait_for",
            json!({ "tab": tab_id, "pattern": "$", "timeout_ms": 5000 }),
        ),
        request(
            "tabs.run_command",
            json!({ "tab": tab_id, "command": "echo hi", "timeout_ms": 5000, "mode": "shell" }),
        ),
    ];
    let attended = CallOrigin::new("run.lua", true);

    for read in reads {
        let method = read.method();
        let task = ui.call(read, attended.clone());
        let err = ui.finish(task).await.expect_err(method);
        assert_eq!(err.kind, ErrorKind::PermissionDenied, "{method}");
        assert_eq!(
            err.message,
            "this session does not let scripts read its tab"
        );
    }
    let task = ui.call(
        request(
            "tabs.send_text",
            json!({ "tab": tab_id, "text": "echo typed\r" }),
        ),
        attended.clone(),
    );
    ui.finish(task).await.expect("typing is not reading");
    assert_eq!(
        occurrences(&transport.written(), b"echo hi"),
        0,
        "the command was never typed"
    );
    ui.until(|_| occurrences(&transport.written(), b"echo typed") == 1)
        .await;

    let mut lifted = created.clone();
    lifted["scripts_read_blocked"] = json!(false);
    let task = ui.call(
        request("sessions.update", json!({ "session": lifted })),
        attended.clone(),
    );
    ui.finish(task).await.expect("attended lift");
    let task = ui.call(
        request("tabs.read_screen", json!({ "tab": tab_id })),
        attended,
    );
    let screen = ui.finish(task).await.expect("readable once lifted");
    remote.abort();

    assert!(
        screen["lines"]
            .as_array()
            .is_some_and(|lines| !lines.is_empty())
    );
}
