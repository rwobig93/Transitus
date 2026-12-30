use std::collections::{BTreeMap, VecDeque};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use tokio::sync::mpsc;
use transitus_core::model::{FolderId, ProtocolConfig, SshSessionConfig};
use transitus_core::settings::{LockedFields, ProxyMode};
use transitus_proto::lifecycle::ReconnectPolicy;
use transitus_proto::transport::ConnectTarget;
use transitus_script::api::{self, Api, ApiError, CancelToken, ErrorKind, TabKind, TabState};
use transitus_script::host::{
    EngineRegistry, LogStream, MemoryLog, RunOrigin, RunRequest, ScriptHost,
};

use super::*;
use crate::panels::session_tree::{QuickConnect, QuickProtocol, SessionTree};
use crate::session::spec::ConnectSpec;
use crate::session::test_support::{Harness, RecordingTransport, bounded};
use crate::session::transports::{Connector, Launch};
use crate::widgets::remote_display::RemoteDisplay;
use crate::workspace::{Content, TabId};
use transitus_core::button_bar::HookArg;

mod bound_secrets;
mod builtin_scripts;
mod consent_review;
mod entry_scripts;
mod exit_triggers;
mod export;
mod forwards;
mod import;
mod link_passwords;
mod parameters;
mod properties_secrets;
mod read_text;
mod result_window;
mod run_command;
mod run_updates;
mod scoped_defaults;
mod script_secrets;
mod script_settings;
mod tab_holds;
mod tab_needs;
mod trigger_gate;
mod triggered_runs;
mod triggers;
mod vault_bound;

/// Hands the one connection its recording transport.
struct OneTransport(Mutex<VecDeque<RecordingTransport>>);

impl Connector for OneTransport {
    fn launch(
        &self,
        _tab: TabId,
        _spec: &ConnectSpec,
        _cols: u16,
        _rows: u16,
    ) -> Result<Launch, String> {
        let transport = self
            .0
            .lock()
            .expect("lock")
            .pop_front()
            .expect("a transport");
        Ok(Launch::spawn(
            transport,
            ConnectTarget::new("test"),
            ReconnectPolicy::default(),
            None,
        ))
    }
}

/// A harness with one connected Telnet tab.
async fn connected() -> (Harness, TabId, RecordingTransport) {
    let transport = RecordingTransport::new();
    let mut h = Harness::new(OneTransport(Mutex::new(VecDeque::from(
        [transport.clone()],
    ))));
    let spec = ConnectSpec::quick(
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
    let _ = h
        .sessions
        .connect_spec(spec, None, &h.effective, &h.locked, &mut h.windows);
    let tab = h.sessions.tabs().next().expect("tab");
    h.pump_until(|h| h.sessions.is_connected(tab)).await;
    (h, tab, transport)
}

fn ask<T>(
    call: impl FnOnce(host::Answer<T>) -> HostCall,
    live: &mut Live<'_>,
) -> Result<T, ApiError> {
    let (tx, mut rx) = tokio::sync::oneshot::channel();
    call(crate::vnc::Reply::new(tx)).answer(live);
    rx.try_recv().expect("answered")
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_host_lists_tabs_and_refuses_text_on_remote_displays_and_unknown_tabs() {
    let (mut h, tab, _transport) = connected().await;
    let main = h.windows.main_window();
    let display = h
        .windows
        .workspace_mut(main)
        .expect("main workspace")
        .open_content(
            "desk",
            None,
            Content::RemoteDisplay(Box::new(RemoteDisplay::blank())),
        );
    let mut rdp = RdpSessions::default();
    let mut live = Live {
        sessions: &mut h.sessions,
        rdp: &mut rdp,
        windows: &mut h.windows,
        data_dir: None,
        holds: TabHolds::default(),
    };

    let tabs = ask(HostCall::Tabs, &mut live).expect("tabs");
    let remote = api::TabId(display.get());
    let sent = ask(
        |reply| HostCall::Send(remote, host::Bytes(b"x".to_vec()), reply),
        &mut live,
    );
    let missing = ask(
        |reply| HostCall::Screen(api::TabId(u64::MAX), reply),
        &mut live,
    );

    assert_eq!(tabs.len(), 2);
    assert_eq!(tabs[0].id, api::TabId(tab.get()));
    assert_eq!(tabs[0].kind, TabKind::Terminal);
    assert_eq!(tabs[0].state, TabState::Connected);
    assert_eq!(tabs[1].kind, TabKind::RemoteDisplay);
    assert_eq!(sent.expect_err("remote").kind, ErrorKind::InvalidRequest);
    assert_eq!(missing.expect_err("missing").kind, ErrorKind::NotFound);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_host_lists_file_manager_tabs_with_their_state_and_refuses_text_on_them() {
    let (mut h, tab, _transport) = connected().await;
    let main = h.windows.main_window();
    let files = h
        .windows
        .workspace_mut(main)
        .expect("main workspace")
        .open_content(
            "files",
            None,
            Content::Files(Box::new(crate::files::FilesTab::new(
                "alice@files:22",
                "SFTP",
                Arc::new(crate::file_browser::OsFs),
                None,
            ))),
        );
    let mut rdp = RdpSessions::default();
    let mut live = Live {
        sessions: &mut h.sessions,
        rdp: &mut rdp,
        windows: &mut h.windows,
        data_dir: None,
        holds: TabHolds::default(),
    };
    let id = api::TabId(files.get());
    let listed = |live: &mut Live<'_>| {
        ask(HostCall::Tabs, live)
            .expect("tabs")
            .into_iter()
            .find(|info| info.id == id)
    };

    let connecting = listed(&mut live).expect("the file tab is listed");
    live.windows.files_tab_mut(files).expect("file tab").down(
        crate::files::LinkEnd::of_text("host unreachable".into())
            .failure(crate::widgets::failure_panel::FailureReason::ConnectFailed),
    );
    let down = listed(&mut live).expect("listed");
    ask(|reply| HostCall::Disconnect(id, reply), &mut live).expect("disconnect");
    let closed = listed(&mut live).expect("listed");
    let tabs = ask(HostCall::Tabs, &mut live).expect("tabs");

    let refused = [
        ask(
            |reply| HostCall::Send(id, host::Bytes(b"x".to_vec()), reply),
            &mut live,
        )
        .map(|_| ()),
        ask(|reply| HostCall::Screen(id, reply), &mut live).map(|_| ()),
        ask(|reply| HostCall::Scrollback(id, 5, reply), &mut live).map(|_| ()),
        ask(|reply| HostCall::Text(id, reply), &mut live).map(|_| ()),
    ];
    let missing = ask(
        |reply| HostCall::Text(api::TabId(u64::MAX), reply),
        &mut live,
    );

    assert_eq!(connecting.kind, TabKind::Files);
    assert_eq!(connecting.title, "files");
    assert_eq!(connecting.state, TabState::Connecting);
    assert_eq!(
        down.state,
        TabState::Disconnected {
            reason: "host unreachable".into()
        }
    );
    assert_eq!(
        closed.state,
        TabState::Disconnected {
            reason: String::new()
        }
    );
    assert_eq!(tabs.len(), 2, "the terminal tab is still listed");
    assert_eq!(tabs[0].id, api::TabId(tab.get()));
    assert_eq!(tabs[0].kind, TabKind::Terminal);
    for result in refused {
        assert_eq!(result.expect_err("refused").kind, ErrorKind::InvalidRequest);
    }
    assert_eq!(missing.expect_err("missing").kind, ErrorKind::NotFound);
}

/// End to end: a Lua script on its own thread sends to a terminal tab and waits for the reply
/// through [`GuiHost`], while this test plays the UI thread answering its calls.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_script_drives_a_terminal_tab_through_the_gui_host() {
    let (mut h, tab, transport) = connected().await;
    let (events, mut rx) = mpsc::unbounded_channel();
    let api = Api::open(
        h.dir.path(),
        LockedFields::default(),
        Arc::new(GuiHost::new(events, VaultSlot::default())),
    )
    .expect("api");
    let scripts = ScriptHost::new(Arc::new(api), EngineRegistry::builtin());
    let script = h.dir.path().join("show.lua");
    std::fs::write(
        &script,
        r#"
        -- transitus:capabilities
        -- api = ["tabs:read", "tabs:write"]
        local tab = transitus.tabs.list()[1]
        assert(tab.kind == "terminal" and tab.state.state == "connected")
        transitus.tabs.send_text{ tab = tab.id, text = "show version\r" }
        local found = transitus.tabs.wait_for{
            tab = tab.id, pattern = "Version \\d+", regex = true, timeout_ms = 10000,
        }
        print(found.text)
        "#,
    )
    .expect("script");
    let log = Arc::new(MemoryLog::default());
    let request = RunRequest {
        path: script,
        args: BTreeMap::new(),
        cancel: CancelToken::new(),
        log: log.clone(),
        origin: RunOrigin::default().with_tab(Some(api::TabId(tab.get()))),
    };
    let run = std::thread::spawn(move || scripts.run(request));
    let mut rdp = RdpSessions::default();
    let mut replied = false;

    let served = tokio::time::timeout(Duration::from_secs(20), async {
        while !run.is_finished() {
            while let Ok(event) = rx.try_recv() {
                if let Event::Host(call) = event {
                    call.answer(&mut Live {
                        sessions: &mut h.sessions,
                        rdp: &mut rdp,
                        windows: &mut h.windows,
                        data_dir: None,
                        holds: TabHolds::default(),
                    });
                }
            }
            h.pump();
            if !replied && transport.written() == b"show version\r" {
                transport.peer().send(b"IOS Version 15.2\r\nswitch# ").await;
                replied = true;
            }
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
    })
    .await;

    served.expect("the script finished");
    run.join().expect("run thread").expect("script ran");
    assert_eq!(log.lines(), [(LogStream::Output, "Version 15".to_owned())]);
}

/// End to end: a Lua script clicks a button of a bar on a given tab and is refused for a button
/// that needs a value or does not exist; this test plays the UI thread, which hands the call to
/// the button bar panel.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_script_invokes_a_bar_button_on_a_tab_through_the_button_bar_panel() {
    use transitus_core::button_bar::{ButtonAction, EscapedString};
    use transitus_core::model::{Button, ButtonBar, ButtonBarId};

    use crate::panels::Slot;

    let (mut h, tab, transport) = connected().await;
    let (events, mut rx) = mpsc::unbounded_channel();
    let api = Api::open(
        h.dir.path(),
        LockedFields::default(),
        Arc::new(GuiHost::new(events, VaultSlot::default())),
    )
    .expect("api");
    let scripts = ScriptHost::new(Arc::new(api), EngineRegistry::builtin());
    let entry = |label: &str, text: &str| Button {
        label: label.into(),
        action: ButtonAction::SendString(EscapedString::parse(text).expect("parses")),
        hook_args: Default::default(),
        hook_ask: false,
    };
    let bar = ButtonBar {
        id: ButtonBarId::random(),
        name: "Diag".into(),
        buttons: vec![
            entry("Host", "show {host}\\r"),
            entry("Ask", "vlan {prompt:Id}"),
        ],
        schema_version: ButtonBar::SCHEMA_VERSION,
    };
    transitus_core::storage::TypedStore::<ButtonBar>::open(h.dir.path(), 3)
        .expect("bar store")
        .save(&bar)
        .expect("save bar");
    let mut panels = Panels::<crate::app::Message>::default();
    panels
        .register(ButtonBarPanel::default(), Slot::Bottom)
        .expect("register");
    panels
        .host_mut::<ButtonBarPanel>(&ButtonBarPanel::panel_id())
        .expect("panel")
        .open(h.dir.path(), h.dir.path(), VaultSlot::default());
    let script = h.dir.path().join("click.lua");
    std::fs::write(
        &script,
        format!(
            r#"
            -- transitus:capabilities
            -- api = ["tabs:read", "tabs:write"]
            local tab = transitus.tabs.list()[1]
            local bar = "{}"
            transitus.button_bars.invoke{{ tab = tab.id, bar = bar, button = 0 }}
            local asked = pcall(transitus.button_bars.invoke, {{ tab = tab.id, bar = bar, button = 1 }})
            local missing = pcall(transitus.button_bars.invoke, {{ tab = tab.id, bar = bar, button = 9 }})
            print(tostring(asked) .. " " .. tostring(missing))
            "#,
            bar.id.0
        ),
    )
    .expect("script");
    let log = Arc::new(MemoryLog::default());
    let request = RunRequest {
        path: script,
        args: BTreeMap::new(),
        cancel: CancelToken::new(),
        log: log.clone(),
        origin: RunOrigin::default().with_tab(Some(api::TabId(tab.get()))),
    };
    let run = std::thread::spawn(move || scripts.run(request));
    let mut automation = Automation::default();
    let mut rdp = RdpSessions::default();

    let served = tokio::time::timeout(Duration::from_secs(20), async {
        while !run.is_finished() {
            while let Ok(event) = rx.try_recv() {
                let _ = automation.update(
                    Message::Event(event),
                    &mut h.sessions,
                    &mut rdp,
                    &mut h.windows,
                    &mut panels,
                );
            }
            h.pump();
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
    })
    .await;

    served.expect("the script finished");
    run.join().expect("run thread").expect("script ran");
    assert_eq!(log.lines(), [(LogStream::Output, "false false".to_owned())]);
    assert_eq!(transport.written(), b"show core-sw1\r");
}

/// A call about a button answers with the kind of the problem, and a tab that is not a session
/// is not found.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_invoke_names_the_kind_of_what_went_wrong() {
    use crate::panels::button_bar_panel::InvokeError;
    use crate::panels::button_gate::Reason;

    let (mut h, tab, _transport) = connected().await;
    let mut rdp = RdpSessions::default();
    let live = Live {
        sessions: &mut h.sessions,
        rdp: &mut rdp,
        windows: &mut h.windows,
        data_dir: None,
        holds: TabHolds::default(),
    };

    assert_eq!(live.terminal(api::TabId(tab.get())), Ok(tab));
    assert_eq!(
        live.terminal(api::TabId(u64::MAX))
            .expect_err("no such tab")
            .kind,
        ErrorKind::NotFound
    );
    let kinds = |error| ApiError::from(error).kind;
    assert_eq!(kinds(InvokeError::NoSuchBar), ErrorKind::NotFound);
    assert_eq!(kinds(InvokeError::NoSuchButton), ErrorKind::NotFound);
    assert_eq!(kinds(InvokeError::NoSuchTab), ErrorKind::NotFound);
    let refused = |reason| kinds(InvokeError::Refused(reason));
    assert_eq!(refused(Reason::NotConnected), ErrorKind::Unavailable);
    assert_eq!(refused(Reason::Rdp), ErrorKind::InvalidRequest);
    assert_eq!(refused(Reason::Files), ErrorKind::InvalidRequest);
    assert_eq!(refused(Reason::LocalShell), ErrorKind::PermissionDenied);
    assert_eq!(
        kinds(InvokeError::MissingAnswers(vec!["Name".into()])),
        ErrorKind::InvalidRequest
    );
    assert_eq!(
        kinds(InvokeError::UnknownAnswer("Other".into())),
        ErrorKind::InvalidRequest
    );
    assert_eq!(
        kinds(InvokeError::Failed("x".into())),
        ErrorKind::Unavailable
    );
    assert_eq!(kinds(InvokeError::VaultDenied), ErrorKind::PermissionDenied);
}

/// Sends and broadcasts reach a VNC tab as typed keys and a terminal tab as the same bytes; a VNC
/// tab that cannot be typed into reports why, takes no reads, and bytes that are not text.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_send_and_a_broadcast_type_into_a_vnc_tab_and_write_bytes_to_a_terminal_tab() {
    use transitus_core::broadcast::SendTarget;

    use crate::vnc::tests::{open_key_tab, pump_until, state};

    let (mut h, terminal, transport) = connected().await;
    let (mut vnc, mut hub, desk, mut keys) = open_key_tab(&mut h.windows).await;
    let desk_tab = desk;
    let (terminal, desk) = (api::TabId(terminal.get()), api::TabId(desk.get()));
    let mut rdp = RdpSessions::default();
    let bytes = |text: &[u8]| host::Bytes(text.to_vec());
    let (l, s, enter, up) = (0x6c, 0x73, 0xFF0D, 0xFF52);
    let reached = |tabs: Vec<api::TabId>| {
        let mut tabs: Vec<u64> = tabs.into_iter().map(|tab| tab.0).collect();
        tabs.sort_unstable();
        tabs
    };

    macro_rules! live {
        () => {
            Live {
                sessions: &mut h.sessions,
                rdp: &mut rdp,
                windows: &mut h.windows,
                data_dir: None,
                holds: TabHolds::default(),
            }
        };
    }

    let connecting = ask(
        |reply| HostCall::Send(desk, bytes(b"ls\r"), reply),
        &mut live!(),
    );
    let early = ask(
        |reply| {
            HostCall::Broadcast(
                SendTarget::AllTabsInWindow,
                bytes(b"x\r"),
                api::BroadcastCaller {
                    local_shells: api::LocalShellAccess::Refused,
                    run: None,
                },
                reply,
            )
        },
        &mut live!(),
    )
    .expect("broadcast");
    assert_eq!(
        connecting.expect_err("not connected yet").kind,
        ErrorKind::Unavailable,
        "the refusal of a tab still connecting is an error"
    );
    assert_eq!(
        reached(early),
        [terminal.0],
        "the broadcast leaves the VNC tab out"
    );

    pump_until(&mut vnc, &mut hub, &mut h.windows, |windows| {
        state(windows, desk_tab) == crate::vnc::tab::TabState::Connected
    })
    .await;

    let typed = ask(
        |reply| HostCall::Send(desk, bytes(b"ls\r"), reply),
        &mut live!(),
    )
    .expect("typed");
    assert_eq!(typed.skipped, 0, "every character has a key");
    for expected in [
        (true, l),
        (false, l),
        (true, s),
        (false, s),
        (true, enter),
        (false, enter),
    ] {
        assert_eq!(bounded(keys.recv()).await, Some(expected));
    }
    let partly = ask(
        |reply| HostCall::Send(desk, bytes("s\u{1F600}".as_bytes()), reply),
        &mut live!(),
    )
    .expect("typed");
    assert_eq!(
        partly.skipped, 1,
        "a character outside the basic plane has no key"
    );
    for expected in [(true, s), (false, s)] {
        assert_eq!(bounded(keys.recv()).await, Some(expected));
    }
    ask(
        |reply| HostCall::Send(desk, bytes(b"\x1b[A"), reply),
        &mut live!(),
    )
    .expect("a key");
    for expected in [(true, up), (false, up)] {
        assert_eq!(bounded(keys.recv()).await, Some(expected));
    }
    let not_text = ask(
        |reply| HostCall::Send(desk, bytes(b"\xff"), reply),
        &mut live!(),
    );
    assert_eq!(
        not_text.expect_err("not UTF-8").kind,
        ErrorKind::InvalidRequest
    );

    let both = ask(
        |reply| {
            HostCall::Broadcast(
                SendTarget::AllTabsInWindow,
                bytes(b"ls\r"),
                api::BroadcastCaller {
                    local_shells: api::LocalShellAccess::Refused,
                    run: None,
                },
                reply,
            )
        },
        &mut live!(),
    )
    .expect("broadcast");
    assert_eq!(reached(both), [terminal.0, desk.0]);
    for expected in [
        (true, l),
        (false, l),
        (true, s),
        (false, s),
        (true, enter),
        (false, enter),
    ] {
        assert_eq!(bounded(keys.recv()).await, Some(expected));
    }
    let to_terminal = ask(
        |reply| HostCall::Send(terminal, bytes("\u{1F600}".as_bytes()), reply),
        &mut live!(),
    )
    .expect("written");
    assert_eq!(to_terminal.skipped, 0, "a terminal tab takes every byte");
    h.pump_until(|_| transport.written() == "x\rls\r\u{1F600}".as_bytes())
        .await;

    let reads = [
        ask(|reply| HostCall::Screen(desk, reply), &mut live!()).map(|_| ()),
        ask(|reply| HostCall::Scrollback(desk, 5, reply), &mut live!()).map(|_| ()),
        ask(|reply| HostCall::Text(desk, reply), &mut live!()).map(|_| ()),
    ];
    for read in reads {
        assert_eq!(
            read.expect_err("terminal only").kind,
            ErrorKind::InvalidRequest
        );
    }
}

/// A button of a bar clicked by the API types into a VNC tab and is refused on a remote display
/// that is not VNC.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_button_invoked_by_the_api_types_into_a_vnc_tab() {
    use transitus_core::button_bar::{ButtonAction, EscapedString};
    use transitus_core::model::{Button, ButtonBar, ButtonBarId};

    use crate::panels::Slot;
    use crate::vnc::tests::{open_key_tab, pump_until, state};

    let (mut h, _terminal, _transport) = connected().await;
    let (mut vnc, mut hub, desk, mut keys) = open_key_tab(&mut h.windows).await;
    let main = h.windows.main_window();
    let display = h
        .windows
        .workspace_mut(main)
        .expect("main workspace")
        .open_content(
            "desk",
            None,
            Content::RemoteDisplay(Box::new(RemoteDisplay::blank())),
        );
    let bar = ButtonBar {
        id: ButtonBarId::random(),
        name: "Diag".into(),
        buttons: vec![
            Button {
                label: "Ls".into(),
                action: ButtonAction::SendString(EscapedString::parse("ls\\r").expect("parses")),
                hook_args: Default::default(),
                hook_ask: false,
            },
            Button {
                label: "Ask".into(),
                action: ButtonAction::SendString(
                    EscapedString::parse("{prompt:Key}").expect("parses"),
                ),
                hook_args: Default::default(),
                hook_ask: false,
            },
        ],
        schema_version: ButtonBar::SCHEMA_VERSION,
    };
    transitus_core::storage::TypedStore::<ButtonBar>::open(h.dir.path(), 3)
        .expect("bar store")
        .save(&bar)
        .expect("save bar");
    let mut panels = Panels::<crate::app::Message>::default();
    panels
        .register(ButtonBarPanel::default(), Slot::Bottom)
        .expect("register");
    panels
        .host_mut::<ButtonBarPanel>(&ButtonBarPanel::panel_id())
        .expect("panel")
        .open(h.dir.path(), h.dir.path(), VaultSlot::default());
    let mut automation = Automation::default();
    let mut rdp = RdpSessions::default();
    let mut invoke_with = |tab: TabId, button: u32, answers, h: &mut Harness| {
        let (tx, mut rx) = tokio::sync::oneshot::channel();
        let call = HostCall::InvokeButton(
            api::TabId(tab.get()),
            bar.id,
            button,
            answers,
            api::VaultAccess::none(),
            crate::vnc::Reply::new(tx),
        );
        let _ = automation.update(
            Message::Event(Event::Host(call)),
            &mut h.sessions,
            &mut rdp,
            &mut h.windows,
            &mut panels,
        );
        rx.try_recv().expect("answered")
    };
    let none = api::ButtonAnswers::default;

    let connecting = invoke_with(desk, 0, none(), &mut h);
    assert_eq!(
        connecting.expect_err("not connected yet").kind,
        ErrorKind::Unavailable
    );
    pump_until(&mut vnc, &mut hub, &mut h.windows, |windows| {
        state(windows, desk) == crate::vnc::tab::TabState::Connected
    })
    .await;

    invoke_with(desk, 0, none(), &mut h).expect("typed");
    for expected in [
        (true, 0x6c),
        (false, 0x6c),
        (true, 0x73),
        (false, 0x73),
        (true, 0xFF0D),
        (false, 0xFF0D),
    ] {
        assert_eq!(bounded(keys.recv()).await, Some(expected));
    }
    let unanswered = invoke_with(desk, 1, none(), &mut h);
    let refused = unanswered.expect_err("the prompt needs an answer");
    assert_eq!(refused.kind, ErrorKind::InvalidRequest);
    assert!(refused.message.contains("`Key`"), "{}", refused.message);
    let answers =
        api::ButtonAnswers::new(Some(BTreeMap::from([("Key".into(), "x".into())])), false)
            .expect("valid");
    invoke_with(desk, 1, answers, &mut h).expect("typed");
    for expected in [(true, 0x78), (false, 0x78)] {
        assert_eq!(
            bounded(keys.recv()).await,
            Some(expected),
            "only the answered call typed"
        );
    }
    // An RDP tab takes text like a VNC tab, once it is connected; this one never was.
    let refused = invoke_with(display, 0, none(), &mut h).expect_err("RDP is not connected");
    assert_eq!(refused.kind, ErrorKind::Unavailable);
    assert_eq!(
        refused.message,
        strings::button_bars_refusal(crate::panels::button_gate::Reason::NotConnected)
    );
}

/// End to end: an authenticated JSON-RPC client lists the open tab through the local server,
/// the shared API and [`GuiHost`], while this test plays the UI thread answering host calls.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_local_api_client_lists_sessions_and_tabs_through_the_gui_host() {
    use transitus_script::rpc::RpcClient;

    use super::local_api::test_support::{TestEndpoint, client_token};

    let (mut h, tab, _transport) = connected().await;
    let mut automation = Automation::default();
    let (events, mut rx) = mpsc::unbounded_channel();
    automation.events = events;
    let mut panels = Panels::default();
    let _ = automation.open(
        h.dir.path(),
        h.dir.path(),
        &h.dir.path().join(ScriptLibrary::DIR_NAME),
        LockedFields::default(),
        PolicyBaseline::default(),
        VaultSlot::default(),
        &mut panels,
    );
    let fixture = TestEndpoint::new();
    automation.set_local_api(fixture.local_api());
    let notice = automation.sync_local_api(&h.effective, &h.locked);
    assert_eq!(notice, None);
    assert!(automation.local_api_running());
    let token = client_token(&automation.authenticator().expect("authenticator"));
    let endpoint = fixture.endpoint.clone();
    let client = tokio::spawn(async move {
        let mut client = RpcClient::connect(&endpoint, &token).await.expect("client");
        let sessions = client
            .call("sessions.list", serde_json::json!({}))
            .await
            .expect("sessions");
        let tabs = client
            .call("tabs.list", serde_json::Value::Null)
            .await
            .expect("tabs");
        (sessions, tabs)
    });
    let mut rdp = RdpSessions::default();

    let answered = tokio::time::timeout(Duration::from_secs(20), async {
        while !client.is_finished() {
            while let Ok(event) = rx.try_recv() {
                if let Event::Host(call) = event {
                    call.answer(&mut Live {
                        sessions: &mut h.sessions,
                        rdp: &mut rdp,
                        windows: &mut h.windows,
                        data_dir: None,
                        holds: TabHolds::default(),
                    });
                }
            }
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
    })
    .await;

    answered.expect("the client was answered");
    let (sessions, tabs) = client.await.expect("client task");
    assert_eq!(sessions, serde_json::json!([]));
    assert_eq!(tabs.as_array().map(Vec::len), Some(1));
    assert_eq!(tabs[0]["id"], serde_json::json!(tab.get()));
}

#[test]
fn a_button_hook_names_a_library_script_and_starts_it_through_the_app() {
    let dir = tempfile::tempdir().expect("tempdir");
    let (events, mut rx) = mpsc::unbounded_channel();
    let api = Api::open(
        dir.path(),
        LockedFields::default(),
        Arc::new(GuiHost::new(events.clone(), VaultSlot::default())),
    )
    .expect("api");
    let library = ScriptLibrary::in_data_dir(dir.path());
    library.ensure().expect("library");
    std::fs::write(library.root().join("backup.lua"), "").expect("script");
    std::fs::write(dir.path().join("outside.lua"), "").expect("outside");
    let hooks = LibraryHooks {
        library,
        builtin: BuiltinLibrary::default(),
        scripts: Arc::new(ScriptHost::new(Arc::new(api), EngineRegistry::builtin())),
        events,
        gate: Arc::new(AtomicBool::new(true)),
    };
    let hook = |name: &str| ScriptHookId(name.to_owned());

    assert!(hooks.is_registered(&hook("backup.lua")));
    assert!(!hooks.is_registered(&hook("../outside.lua")));
    assert_eq!(
        hooks.run(&hook("missing.lua"), &HookArgs::default(), false, None),
        Err(HookError::NotRegistered(hook("missing.lua")))
    );
    hooks
        .run(&hook("backup.lua"), &HookArgs::default(), false, None)
        .expect("started");
    assert!(matches!(
        rx.try_recv(),
        Ok(Event::Hook(name, args, false, None)) if name == "backup.lua" && args.is_empty()
    ));
    let args = HookArgs::new(vec![HookArg::parse("mode=quick").expect("arg")]).expect("args");
    hooks
        .run(&hook("backup.lua"), &args, true, Some(HookTab(7)))
        .expect("started");
    assert!(matches!(
        rx.try_recv(),
        Ok(Event::Hook(_, sent, true, Some(HookTab(7)))) if sent == args
    ));
}

#[test]
fn the_bar_editor_is_offered_exactly_the_scripts_a_button_hook_accepts() {
    let dir = tempfile::tempdir().expect("tempdir");
    let (events, _rx) = mpsc::unbounded_channel();
    let api = Api::open(
        dir.path(),
        LockedFields::default(),
        Arc::new(GuiHost::new(events.clone(), VaultSlot::default())),
    )
    .expect("api");
    let library = ScriptLibrary::in_data_dir(dir.path());
    library.ensure().expect("library");
    std::fs::create_dir_all(library.root().join("network")).expect("folder");
    std::fs::write(library.root().join("backup.lua"), "").expect("script");
    std::fs::write(library.root().join("network").join("audit.lua"), "").expect("nested");
    std::fs::write(library.root().join("notes.txt"), "").expect("not a script");
    let scripts = Arc::new(ScriptHost::new(Arc::new(api), EngineRegistry::builtin()));
    let hooks = LibraryHooks {
        library: library.clone(),
        builtin: BuiltinLibrary::default(),
        scripts: scripts.clone(),
        events,
        gate: Arc::new(AtomicBool::new(true)),
    };
    let mut automation = Automation::default();
    assert!(automation.script_names().is_none(), "no library yet");

    automation.library = Some(library);
    automation.scripts = Some(scripts);

    let names = automation.script_names().expect("the library lists");
    assert_eq!(*names, ["backup.lua", "network/audit.lua"]);
    for name in names.iter() {
        assert!(hooks.is_registered(&ScriptHookId(name.clone())), "{name}");
    }
    assert!(!hooks.is_registered(&ScriptHookId("notes.txt".to_owned())));
}

#[test]
fn an_empty_library_lists_no_scripts_where_a_missing_one_lists_none() {
    let dir = tempfile::tempdir().expect("tempdir");
    let (events, _rx) = mpsc::unbounded_channel();
    let api = Api::open(
        dir.path(),
        LockedFields::default(),
        Arc::new(GuiHost::new(events, VaultSlot::default())),
    )
    .expect("api");
    let library = ScriptLibrary::in_data_dir(dir.path());
    library.ensure().expect("library");
    let mut automation = Automation {
        library: Some(library),
        ..Automation::default()
    };
    assert!(automation.script_names().is_none(), "no script host yet");

    automation.scripts = Some(Arc::new(ScriptHost::new(
        Arc::new(api),
        EngineRegistry::builtin(),
    )));

    assert_eq!(automation.script_names().as_deref(), Some(&[][..]));
}

#[tokio::test]
async fn a_custom_library_folder_is_listed_and_resolved_instead_of_the_data_folder_one() {
    let data = tempfile::tempdir().expect("data");
    let elsewhere = tempfile::tempdir().expect("elsewhere");
    let custom = elsewhere.path().join("library");
    let default = data.path().join(ScriptLibrary::DIR_NAME);
    std::fs::create_dir_all(&default).expect("default folder");
    std::fs::write(default.join("default.lua"), "").expect("default script");
    std::fs::create_dir_all(custom.join("net")).expect("custom folder");
    std::fs::write(custom.join("net").join("backup.lua"), "").expect("custom script");
    std::fs::write(elsewhere.path().join("outside.lua"), "").expect("outside");

    let mut automation = Automation::default();
    let mut panels = Panels::default();
    let _ = automation.open(
        data.path(),
        data.path(),
        &custom,
        LockedFields::default(),
        PolicyBaseline::default(),
        VaultSlot::default(),
        &mut panels,
    );

    let library = automation.library.clone().expect("library");
    assert_eq!(library.root(), custom);
    assert_eq!(
        *automation.script_names().expect("listed"),
        ["net/backup.lua"],
        "the data folder's scripts are not offered"
    );
    let hooks = LibraryHooks {
        library,
        builtin: BuiltinLibrary::default(),
        scripts: automation.scripts.clone().expect("script host"),
        events: automation.events.clone(),
        gate: automation.builtin_runs.clone(),
    };
    let hook = |name: &str| ScriptHookId(name.to_owned());
    assert!(hooks.is_registered(&hook("net/backup.lua")));
    assert!(!hooks.is_registered(&hook("default.lua")));
    assert!(!hooks.is_registered(&hook("../outside.lua")));
    assert_eq!(
        hooks.run(&hook("../outside.lua"), &HookArgs::default(), false, None),
        Err(HookError::NotRegistered(hook("../outside.lua")))
    );
}

/// The grants file is the config folder's, not the data folder's, and is read at each run.
#[test]
fn the_gui_script_host_honours_the_grants_file_of_the_config_folder() {
    let data = tempfile::tempdir().expect("data");
    let config = tempfile::tempdir().expect("config");
    let library = data.path().join(ScriptLibrary::DIR_NAME);
    std::fs::create_dir_all(&library).expect("library");
    let source = "print(#transitus.sessions.list())";
    let script = library.join("list.lua");
    std::fs::write(&script, source).expect("script");
    let grant = format!(
        "[[grant]]\nscript = \"list.lua\"\nsha256 = \"{}\"\napi = [\"sessions:read\"]\n",
        transitus_script::host::Script::new(&script, source).sha256()
    );
    let mut automation = Automation::default();
    let mut panels = Panels::default();
    let _ = automation.open(
        data.path(),
        config.path(),
        &library,
        LockedFields::default(),
        PolicyBaseline::default(),
        VaultSlot::default(),
        &mut panels,
    );
    let scripts = automation.scripts.clone().expect("script host");
    let run = || {
        let log = Arc::new(MemoryLog::default());
        let result = scripts.run(RunRequest {
            path: script.clone(),
            args: BTreeMap::new(),
            cancel: CancelToken::new(),
            log: log.clone(),
            origin: RunOrigin::default(),
        });
        (result, log)
    };

    std::fs::write(data.path().join(ScriptGrants::FILE_NAME), &grant).expect("data grants");
    let (ignored, _) = run();
    std::fs::write(config.path().join(ScriptGrants::FILE_NAME), &grant).expect("grants");
    let (granted, log) = run();

    assert_eq!(
        ignored
            .expect_err("the data folder's file is not read")
            .kind,
        ErrorKind::PermissionDenied
    );
    granted.expect("granted");
    assert_eq!(log.lines(), [(LogStream::Output, "0".to_owned())]);
}

#[test]
fn a_run_log_is_capped_for_the_panel() {
    let (events, mut rx) = mpsc::unbounded_channel();
    let log = PanelLog {
        run: RunId(1),
        events,
        lines: AtomicUsize::new(0),
    };

    for _ in 0..MAX_RUN_LINES + 10 {
        log.line(LogStream::Output, &"x".repeat(MAX_LINE_CHARS * 2));
    }
    log.line(LogStream::Error, "Lua: script.lua:9: boom");

    let mut lines = Vec::new();
    while let Ok(Event::Run(_, RunEvent::Line(stream, text))) = rx.try_recv() {
        lines.push((stream, text));
    }
    assert_eq!(lines.len(), MAX_RUN_LINES + 2);
    assert_eq!(lines[0].1.chars().count(), MAX_LINE_CHARS);
    assert_eq!(lines[MAX_RUN_LINES].0, LogStream::Error);
    assert_eq!(
        lines.last(),
        Some(&(LogStream::Error, "Lua: script.lua:9: boom".to_owned())),
        "how the run ended is always shown"
    );
}

/// Python runs go through the local API: with it off they fail at once with the notice;
/// with it serving they reach the runner (which here finds no bundled interpreter).
#[test]
fn a_python_run_needs_the_local_api_and_fails_at_once_without_it() {
    use super::local_api::test_support::{TestEndpoint, runtime, settings};

    let rt = runtime();
    let _guard = rt.enter();
    let dir = tempfile::tempdir().expect("tempdir");
    let mut automation = Automation::default();
    let mut panels = Panels::default();
    let _ = automation.open(
        dir.path(),
        dir.path(),
        &dir.path().join(ScriptLibrary::DIR_NAME),
        LockedFields::default(),
        PolicyBaseline::default(),
        VaultSlot::default(),
        &mut panels,
    );
    let fixture = TestEndpoint::new();
    automation.set_local_api(fixture.local_api());
    let script = dir.path().join("job.py");
    std::fs::write(
        &script,
        "# transitus:capabilities\n# api = [\"sessions:read\"]\nprint('hi')\n",
    )
    .expect("script");
    let run = |automation: &Automation| {
        let started = std::time::Instant::now();
        let result = automation
            .scripts
            .as_ref()
            .expect("script host")
            .run(RunRequest {
                path: script.clone(),
                args: BTreeMap::new(),
                cancel: CancelToken::new(),
                log: Arc::new(MemoryLog::default()),
                origin: RunOrigin::default(),
            });
        assert!(
            started.elapsed() < Duration::from_secs(10),
            "it did not hang"
        );
        result.expect_err("no interpreter or no local API")
    };

    let (off, locked) = settings(false, true);
    let _ = automation.sync_local_api(&off, &locked);
    let refused = run(&automation);
    let (on, unlocked) = settings(true, false);
    let _ = automation.sync_local_api(&on, &unlocked);
    let served = automation.served.get().expect("served while running");
    let reached = run(&automation);
    automation.stop_local_api();

    assert_eq!(refused.kind, ErrorKind::Unavailable);
    assert_eq!(refused.message, strings::SCRIPTS_PYTHON_NEEDS_LOCAL_API);
    assert_eq!(served.1, fixture.endpoint);
    assert_ne!(reached.message, strings::SCRIPTS_PYTHON_NEEDS_LOCAL_API);
    assert!(automation.served.get().is_none(), "cleared when stopped");
}

/// Ticks `tree` until `done` or a deadline, then a while longer so a duplicate report would
/// have time to arrive, publishing what it reports through `automation` as the app routes it.
fn pump_tree(tree: &mut SessionTree, automation: &Automation, done: impl Fn() -> bool) {
    use crate::panels::session_tree::{Action, Message};

    let deadline = std::time::Instant::now() + Duration::from_secs(5);
    let mut extra = 15;
    while extra > 0 {
        if done() || std::time::Instant::now() > deadline {
            extra -= 1;
        }
        std::thread::sleep(Duration::from_millis(20));
        for action in tree.update(Message::Tick).actions {
            if let Action::StoreChanged(events) = action {
                automation.publish_store_change(events);
            }
        }
    }
}

fn ssh_request(name: &str, folder: FolderId) -> api::CreateSessionRequest {
    api::CreateSessionRequest {
        accent: None,
        name: name.to_owned(),
        folder: Some(folder),
        tags: Vec::new(),
        protocol: ProtocolConfig::Ssh(SshSessionConfig {
            host: "10.0.0.1".to_owned(),
            ..Default::default()
        }),
        description: String::new(),
        notes: String::new(),
        protocol_profile: None,
        scripts_read_blocked: false,
    }
}

async fn create_through(api: &api::Api, request: api::CreateSessionRequest) -> SessionId {
    let created = api
        .call(
            api::Request::CreateSession(request),
            &api::CancelToken::new(),
        )
        .await
        .expect("session");
    serde_json::from_value(created["id"].clone()).expect("id")
}

#[tokio::test]
async fn api_writes_are_published_once_and_another_process_writes_are_published_too() {
    let dir = tempfile::tempdir().expect("tempdir");
    let mut automation = Automation::default();
    let mut panels = Panels::default();
    let _ = automation.open(
        dir.path(),
        dir.path(),
        &dir.path().join(ScriptLibrary::DIR_NAME),
        LockedFields::default(),
        PolicyBaseline::default(),
        VaultSlot::default(),
        &mut panels,
    );
    let api = automation.api.clone().expect("api");
    let mut tree = SessionTree::new();
    tree.open_loaded(dir.path());
    let mut events = api.events().subscribe();

    let folder = api
        .store()
        .create_folder("Lab".into(), None)
        .expect("folder");
    let created = create_through(&api, ssh_request("api", folder.id)).await;
    // Another process has a store (and an event stream) of its own.
    let (outside_events, _) = mpsc::unbounded_channel();
    let outside = api::Api::open(
        dir.path(),
        LockedFields::default(),
        Arc::new(GuiHost::new(outside_events, VaultSlot::default())),
    )
    .expect("outside api");
    let scripted = create_through(&outside, ssh_request("outside", folder.id)).await;
    // The tree reports the outside session after a tick; the ticks around it are also when the
    // API's own writes could be wrongly repeated.
    pump_tree(&mut tree, &automation, || false);
    let mut seen = Vec::new();
    while let Ok(event) = events.try_recv() {
        seen.push(event);
    }

    assert_eq!(
        seen,
        [
            api::Event::FolderCreated { folder: folder.id },
            api::Event::SessionCreated { session: created },
            api::Event::SessionCreated { session: scripted },
        ],
        "each change once: the API's own from the API, the outside one from the tree"
    );
}

#[tokio::test]
async fn a_thousand_store_changes_are_published_without_blocking() {
    let dir = tempfile::tempdir().expect("tempdir");
    let mut automation = Automation::default();
    let mut panels = Panels::default();
    let _ = automation.open(
        dir.path(),
        dir.path(),
        &dir.path().join(ScriptLibrary::DIR_NAME),
        LockedFields::default(),
        PolicyBaseline::default(),
        VaultSlot::default(),
        &mut panels,
    );
    let mut events = automation.api.as_ref().expect("api").events().subscribe();

    // Nobody drains the subscriber, so a publisher that waited for it would never return: getting
    // past this call is the proof. How long it takes (a file stat per event) is not asserted, it
    // varies with the load of the host.
    automation.publish_store_change(
        (0..1_000)
            .map(|_| api::Event::SessionCreated {
                session: SessionId::random(),
            })
            .collect(),
    );

    // The subscriber was not draining, so it is told how many it missed; the rest are there.
    let missed = match events.try_recv() {
        Err(tokio::sync::broadcast::error::TryRecvError::Lagged(missed)) => missed,
        other => panic!("expected a lag report, got {other:?}"),
    };
    let mut kept = 0;
    while events.try_recv().is_ok() {
        kept += 1;
    }
    assert_eq!(missed + kept, 1_000);
}

/// Refreshing lists the library at once with its manifests pending and returns the task that
/// reads them; delivering what that task reads shows each script's capabilities.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn refreshing_the_scripts_panel_returns_before_any_manifest_is_read() {
    let mut h = Harness::new(OneTransport(Mutex::new(VecDeque::new())));
    let mut automation = Automation::default();
    let mut panels = Panels::<crate::app::Message>::default();
    panels
        .register(ScriptsPanel::default(), crate::panels::Slot::Bottom)
        .expect("register");
    let _ = automation.open(
        h.dir.path(),
        h.dir.path(),
        &h.dir.path().join(ScriptLibrary::DIR_NAME),
        LockedFields::default(),
        PolicyBaseline::default(),
        VaultSlot::default(),
        &mut panels,
    );
    let library = automation.library.clone().expect("library");
    std::fs::write(
        library.root().join("api.lua"),
        "-- transitus:capabilities
-- filesystem = [\"missing-dir\"]
",
    )
    .expect("script");
    std::fs::write(
        library.root().join("plain.py"),
        "print('x')
",
    )
    .expect("script");
    let mut rdp = RdpSessions::default();

    let outcome = automation.update(
        Message::Panel(panel::Message::Refresh),
        &mut h.sessions,
        &mut rdp,
        &mut h.windows,
        &mut panels,
    );

    assert!(outcome.task.units() > 0, "the manifests are read by a task");
    let panel = panels
        .host_mut::<ScriptsPanel>(&ScriptsPanel::panel_id())
        .expect("scripts panel");
    let pending = |name: &str| panel.details(name).expect("listed").caps.pending;
    assert!(pending("api.lua") && pending("plain.py"));
}

/// The messages that ask for a script window leave the automation alone: the app opens the window.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_messages_that_open_script_windows_change_nothing_here() {
    let mut h = Harness::new(OneTransport(Mutex::new(VecDeque::new())));
    let mut automation = Automation::default();
    let mut panels = scripts_panel();
    let mut rdp = RdpSessions::default();
    for message in [
        panel::Message::Properties("a.lua".to_owned()),
        panel::Message::OpenRun(panel::RunId(1)),
    ] {
        let outcome = automation.update(
            Message::Panel(message),
            &mut h.sessions,
            &mut rdp,
            &mut h.windows,
            &mut panels,
        );
        assert_eq!(outcome.task.units(), 0);
        assert!(outcome.connect.is_none());
    }
    let panel = panels
        .host_mut::<ScriptsPanel>(&ScriptsPanel::panel_id())
        .expect("scripts panel");
    assert_eq!(panel.run_count(), 0);
    assert_eq!(panel.notice(), None);
}

/// Files dropped on the window are copied into the library root once the drop settles, and the
/// panel lists them and says what happened.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn dropped_files_are_copied_into_the_library_and_listed() {
    let mut h = Harness::new(OneTransport(Mutex::new(VecDeque::new())));
    let mut automation = Automation::default();
    let mut panels = scripts_panel();
    let _ = automation.open(
        h.dir.path(),
        h.dir.path(),
        &h.dir.path().join(ScriptLibrary::DIR_NAME),
        LockedFields::default(),
        PolicyBaseline::default(),
        VaultSlot::default(),
        &mut panels,
    );
    let library = automation.library.clone().expect("library");
    let outside = h.dir.path().join("outside");
    std::fs::create_dir(&outside).expect("outside");
    std::fs::write(outside.join("a.lua"), "print('a')").expect("script");
    std::fs::write(outside.join("notes.txt"), "x").expect("text");
    std::fs::create_dir(outside.join("folder")).expect("folder");
    let mut rdp = RdpSessions::default();
    let mut step = |automation: &mut Automation, message: Message| {
        automation.update(
            message,
            &mut h.sessions,
            &mut rdp,
            &mut h.windows,
            &mut panels,
        )
    };
    let drop = |name: &str| Message::Panel(panel::Message::Dropped(outside.join(name)));

    let first = step(&mut automation, drop("a.lua"));
    let second = step(&mut automation, drop("notes.txt"));
    let third = step(&mut automation, drop("folder"));
    assert!(
        first.task.units() > 0,
        "the first file starts the settle wait"
    );
    assert_eq!(
        second.task.units() + third.task.units(),
        0,
        "one wait per drop"
    );
    assert_eq!(automation.dropped.len(), 3);

    let report = automation.take_drops().expect("a job").run();
    assert!(automation.dropped.is_empty());
    let refreshed = step(
        &mut automation,
        Message::Panel(panel::Message::Imported(report)),
    );

    assert!(refreshed.task.units() > 0, "the list is read again");
    assert_eq!(
        std::fs::read(library.root().join("a.lua")).expect("copy"),
        b"print('a')"
    );
    assert!(!library.root().join("notes.txt").exists());
    assert!(!library.root().join("folder").exists());
    let panel = panels
        .host_mut::<ScriptsPanel>(&ScriptsPanel::panel_id())
        .expect("scripts panel");
    assert!(panel.details("a.lua").is_some(), "the new script is listed");
    let notice = panel.notice().expect("a notice");
    assert!(notice.starts_with("Added 1, not added 2"), "{notice}");
    assert!(notice.contains("notes.txt"), "the first problem: {notice}");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_second_drop_of_the_same_name_is_numbered_and_a_refusal_is_the_whole_notice() {
    let mut h = Harness::new(OneTransport(Mutex::new(VecDeque::new())));
    let mut automation = Automation::default();
    let mut panels = scripts_panel();
    let _ = automation.open(
        h.dir.path(),
        h.dir.path(),
        &h.dir.path().join(ScriptLibrary::DIR_NAME),
        LockedFields::default(),
        PolicyBaseline::default(),
        VaultSlot::default(),
        &mut panels,
    );
    let library = automation.library.clone().expect("library");
    std::fs::write(h.dir.path().join("a.lua"), "").expect("script");
    std::fs::write(h.dir.path().join("b.txt"), "").expect("text");
    let mut rdp = RdpSessions::default();
    let mut notice_after = |name: &str| {
        let path = h.dir.path().join(name);
        let _ = automation.update(
            Message::Panel(panel::Message::Dropped(path)),
            &mut h.sessions,
            &mut rdp,
            &mut h.windows,
            &mut panels,
        );
        let report = automation.take_drops().expect("a job").run();
        let _ = automation.update(
            Message::Panel(panel::Message::Imported(report)),
            &mut h.sessions,
            &mut rdp,
            &mut h.windows,
            &mut panels,
        );
        panels
            .host_mut::<ScriptsPanel>(&ScriptsPanel::panel_id())
            .and_then(|panel| panel.notice().map(str::to_owned))
            .expect("a notice")
    };

    let first = notice_after("a.lua");
    let second = notice_after("a.lua");
    let refused = notice_after("b.txt");

    assert!(first.ends_with("a.lua"), "{first}");
    assert!(second.ends_with("a-copy.lua"), "{second}");
    assert!(refused.starts_with("Not added: `b.txt`"), "{refused}");
    assert!(library.root().join("a-copy.lua").is_file());
    assert!(!library.root().join("b.txt").exists());
}

#[tokio::test]
async fn a_drop_without_a_scripts_panel_is_ignored() {
    let mut h = Harness::new(OneTransport(Mutex::new(VecDeque::new())));
    let mut automation = Automation::default();
    let mut panels = Panels::<crate::app::Message>::default();
    let mut rdp = RdpSessions::default();

    let outcome = automation.update(
        Message::Panel(panel::Message::Dropped(h.dir.path().join("a.lua"))),
        &mut h.sessions,
        &mut rdp,
        &mut h.windows,
        &mut panels,
    );

    assert_eq!(outcome.task.units(), 0);
    assert!(automation.dropped.is_empty());
}

#[tokio::test]
async fn the_gui_host_names_the_asked_entries_only_while_the_vault_is_unlocked() {
    use transitus_core::logging::Secret;
    use transitus_vault::{EntryKind, MasterPasswordKek, Vault, VaultEntry};

    let dir = tempfile::tempdir().expect("vault folder");
    let kek = MasterPasswordKek::for_tests(Secret::new("pw".to_owned())).expect("kek");
    let mut vault = Vault::create(dir.path(), &kek).expect("vault");
    let mut stored = |user: &str| {
        let entry = VaultEntry::new(EntryKind::Password(Secret::new("pw".to_owned())))
            .with_username(user)
            .expect("username");
        vault.put_entry(&entry).expect("entry");
        entry.id
    };
    let (asked, other) = (stored("svc"), stored("root"));
    let vault = Arc::new(Mutex::new(vault));
    let (events, _rx) = mpsc::unbounded_channel();
    let host = GuiHost::new(events, VaultSlot::filled(vault.clone()));

    let unlocked = host.vault_usernames(vec![asked]).await.expect("names");
    vault.lock().expect("lock").lock();
    let locked = host
        .vault_usernames(vec![asked, other])
        .await
        .expect("no error");

    assert_eq!(unlocked, [(asked, "svc".to_owned())].into());
    assert!(locked.is_empty());
}

#[tokio::test]
async fn the_gui_host_finds_entries_by_label_after_the_vault_locks_and_never_without_an_unlock() {
    use transitus_core::logging::Secret;
    use transitus_script::api::{FindVaultRequest, VaultMatch, VaultMatchReason};
    use transitus_vault::{EntryKind, EntryLabel, MasterPasswordKek, Vault, VaultEntry};

    assert_eq!(FindVaultRequest::MAX_LABEL_CHARS, EntryLabel::MAX_CHARS);
    let dir = tempfile::tempdir().expect("vault folder");
    let kek = MasterPasswordKek::for_tests(Secret::new("pw".to_owned())).expect("kek");
    let mut vault = Vault::create(dir.path(), &kek).expect("vault");
    let mut stored = |label: &str| {
        let entry = VaultEntry::new(EntryKind::Password(Secret::new("pw".to_owned())))
            .with_label(label)
            .expect("label");
        vault.put_entry(&entry).expect("entry");
        entry.id
    };
    let (unique, _, _) = (stored("netops-ro"), stored("shared"), stored("shared"));
    vault.lock();
    let never_unlocked = Vault::open(dir.path()).expect("open");
    let vault = Arc::new(Mutex::new(vault));
    let (events, _rx) = mpsc::unbounded_channel();
    let host = GuiHost::new(events, VaultSlot::filled(vault.clone()));
    let asked = || {
        vec![
            "netops-ro".to_owned(),
            "shared".to_owned(),
            "none".to_owned(),
        ]
    };

    let locked = host.vault_find(asked()).await.expect("find");
    assert!(!vault.lock().expect("lock").is_unlocked());
    let unopened = GuiHost::new(
        mpsc::unbounded_channel().0,
        VaultSlot::filled(Arc::new(Mutex::new(never_unlocked))),
    )
    .vault_find(asked())
    .await
    .expect("find");
    let no_vault = GuiHost::new(mpsc::unbounded_channel().0, VaultSlot::default())
        .vault_find(asked())
        .await
        .expect("find");

    assert_eq!(
        locked,
        [
            VaultMatch::found("netops-ro".into(), unique),
            VaultMatch::unmatched("shared".into(), VaultMatchReason::Ambiguous),
            VaultMatch::unmatched("none".into(), VaultMatchReason::Missing),
        ]
    );
    let unavailable: Vec<_> = asked().into_iter().map(VaultMatch::unavailable).collect();
    assert_eq!(unopened, unavailable);
    assert_eq!(no_vault, unavailable);
}

#[tokio::test]
async fn the_gui_host_reads_a_vault_created_after_it_was_built() {
    use transitus_core::logging::Secret;
    use transitus_vault::{EntryKind, MasterPasswordKek, Vault, VaultEntry};

    let slot = VaultSlot::default();
    let (events, _rx) = mpsc::unbounded_channel();
    let host = GuiHost::new(events, slot.clone());
    let not_open = host.vault_entries().await.expect_err("no vault yet");
    assert_eq!(not_open.kind, ErrorKind::Unavailable);
    assert_eq!(not_open.message, "there is no vault");
    slot.mark_unopened();
    let unopened = host.vault_entries().await.expect_err("not opened");
    assert_eq!(unopened.message, "the vault could not be opened");

    let dir = tempfile::tempdir().expect("vault folder");
    let kek = MasterPasswordKek::for_tests(Secret::new("pw".to_owned())).expect("kek");
    let mut vault = Vault::create(dir.path(), &kek).expect("vault");
    let entry = VaultEntry::new(EntryKind::Password(Secret::new("s3cret".to_owned())));
    vault.put_entry(&entry).expect("entry");
    assert!(slot.fill(Arc::new(Mutex::new(vault))));

    assert_eq!(
        host.vault_entries().await.expect("the new vault"),
        [entry.id]
    );
    let password = host
        .resolve_password(transitus_script::api::CallOrigin::anonymous(), entry.id)
        .await
        .expect("password");
    assert_eq!(password.expose_secret(), "s3cret");
}

/// A button hook's arguments reach the script as `transitus.args`; a run from the Scripts panel
/// has none.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_hook_event_runs_the_script_with_the_arguments_of_the_button() {
    let mut h = Harness::new(OneTransport(Mutex::new(VecDeque::new())));
    let mut automation = Automation::default();
    let mut panels = Panels::<crate::app::Message>::default();
    panels
        .register(ScriptsPanel::default(), crate::panels::Slot::Bottom)
        .expect("register");
    let _ = automation.open(
        h.dir.path(),
        h.dir.path(),
        &h.dir.path().join(ScriptLibrary::DIR_NAME),
        LockedFields::default(),
        PolicyBaseline::default(),
        VaultSlot::default(),
        &mut panels,
    );
    let library = automation.library.clone().expect("library");
    std::fs::write(
        library.root().join("args.lua"),
        "print(tostring(transitus.args.mode) .. '|' .. tostring(transitus.args.target))",
    )
    .expect("script");
    let (events, mut rx) = mpsc::unbounded_channel();
    automation.events = events;
    let mut rdp = RdpSessions::default();
    let args = HookArgs::new(vec![
        HookArg::parse("mode=quick").expect("arg"),
        HookArg::parse("target=a=b").expect("arg"),
    ])
    .expect("args");

    let mut lines_of = async |message: Message, automation: &mut Automation| {
        let _ = automation.update(
            message,
            &mut h.sessions,
            &mut rdp,
            &mut h.windows,
            &mut panels,
        );
        let mut lines = Vec::new();
        loop {
            match rx.recv().await.expect("the run reports") {
                Event::Run(_, RunEvent::Line(_, line)) => lines.push(line),
                Event::Run(_, RunEvent::Finished { succeeded }) => {
                    assert!(succeeded, "{lines:?}");
                    return lines;
                }
                _ => {}
            }
        }
    };

    let hooked = lines_of(
        Message::Event(Event::Hook("args.lua".to_owned(), args, false, None)),
        &mut automation,
    )
    .await;
    let listed = lines_of(
        Message::Panel(panel::Message::Run("args.lua".to_owned())),
        &mut automation,
    )
    .await;

    assert_eq!(hooked, ["quick|a=b"]);
    assert_eq!(listed, ["nil|nil"]);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_run_is_bound_to_the_active_tab_of_the_window_used_last() {
    let empty = Harness::new(OneTransport(Mutex::new(VecDeque::new())));
    let (mut h, tab, _transport) = connected().await;

    assert_eq!(invoking_tab(&empty.windows), None, "no tab open");
    assert_eq!(invoking_tab(&h.windows), Some(api::TabId(tab.get())));
    let main = h.windows.main_window();
    let display = h
        .windows
        .workspace_mut(main)
        .expect("main workspace")
        .open_content(
            "desk",
            None,
            Content::RemoteDisplay(Box::new(RemoteDisplay::blank())),
        );
    assert_eq!(invoking_tab(&h.windows), Some(api::TabId(display.get())));
}

/// A run from the Scripts panel cannot type into a tab other than the one active when Run was
/// pressed; the refusal names the bound tab and the scope that would allow it.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_run_from_the_scripts_panel_reaches_only_its_tab() {
    let (mut h, tab, transport) = connected().await;
    let mut automation = Automation::default();
    let mut panels = Panels::<crate::app::Message>::default();
    panels
        .register(ScriptsPanel::default(), crate::panels::Slot::Bottom)
        .expect("register");
    let _ = automation.open(
        h.dir.path(),
        h.dir.path(),
        &h.dir.path().join(ScriptLibrary::DIR_NAME),
        LockedFields::default(),
        PolicyBaseline::default(),
        VaultSlot::default(),
        &mut panels,
    );
    let library = automation.library.clone().expect("library");
    std::fs::write(
        library.root().join("other.lua"),
        format!(
            "-- transitus:capabilities\n-- api = [\"tabs:write\"]\n\
             transitus.tabs.send_text{{ tab = {}, text = 'reboot\\r' }}",
            tab.get() + 1000
        ),
    )
    .expect("script");
    let (events, mut rx) = mpsc::unbounded_channel();
    automation.events = events;
    let mut rdp = RdpSessions::default();

    let _ = automation.update(
        Message::Panel(panel::Message::Run("other.lua".to_owned())),
        &mut h.sessions,
        &mut rdp,
        &mut h.windows,
        &mut panels,
    );
    let mut lines = Vec::new();
    let succeeded = loop {
        match tokio::time::timeout(Duration::from_secs(20), rx.recv())
            .await
            .expect("the run reports")
            .expect("open")
        {
            Event::Run(_, RunEvent::Line(_, line)) => lines.push(line),
            Event::Run(_, RunEvent::Finished { succeeded }) => break succeeded,
            _ => {}
        }
    };

    assert!(!succeeded, "{lines:?}");
    let error = lines.last().expect("an error line");
    assert!(
        error.contains(&format!("bound to tab {}", tab.get())),
        "{error}"
    );
    assert!(error.contains("tabs:any"), "{error}");
    assert!(!transport.written().ends_with(b"reboot\r"));
}

/// An opened automation whose library is `<dir>/library` and whose built-in folder holds
/// `hello.lua` (prints `built-in`) and a helper under `lib/`.
fn with_builtin(
    h: &Harness,
    panels: &mut Panels<crate::app::Message>,
) -> (Automation, mpsc::UnboundedReceiver<Event>) {
    let mut automation = Automation::default();
    let _ = automation.open(
        h.dir.path(),
        h.dir.path(),
        &h.dir.path().join("library"),
        LockedFields::default(),
        PolicyBaseline::default(),
        VaultSlot::default(),
        panels,
    );
    let root = h.dir.path().join("package").join(BuiltinLibrary::DIR_NAME);
    std::fs::create_dir_all(root.join("lib")).expect("helper folder");
    std::fs::write(root.join("hello.lua"), "print('built-in')").expect("script");
    std::fs::write(root.join("lib").join("helper.lua"), "").expect("helper");
    automation.builtin = BuiltinLibrary::new(root);
    let (events, rx) = mpsc::unbounded_channel();
    automation.events = events;
    (automation, rx)
}

fn scripts_panel() -> Panels<crate::app::Message> {
    let mut panels = Panels::<crate::app::Message>::default();
    panels
        .register(ScriptsPanel::default(), crate::panels::Slot::Bottom)
        .expect("register");
    panels
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_builtin_script_runs_through_the_path_of_a_library_script() {
    let mut h = Harness::new(OneTransport(Mutex::new(VecDeque::new())));
    let mut panels = scripts_panel();
    let (mut automation, mut rx) = with_builtin(&h, &mut panels);
    let library = automation.library.clone().expect("library");
    std::fs::write(library.root().join("hello.lua"), "print('mine')").expect("user script");
    std::fs::write(library.root().join("only-mine.lua"), "").expect("user script");
    let mut rdp = RdpSessions::default();

    let mut press = async |name: &str| {
        let _ = automation.update(
            Message::Panel(panel::Message::Run(name.to_owned())),
            &mut h.sessions,
            &mut rdp,
            &mut h.windows,
            &mut panels,
        );
        let mut lines = Vec::new();
        loop {
            match tokio::time::timeout(Duration::from_secs(20), rx.recv())
                .await
                .expect("the run reports")
                .expect("open")
            {
                Event::Run(_, RunEvent::Line(_, line)) => lines.push(line),
                Event::Run(_, RunEvent::Finished { succeeded }) => {
                    assert!(succeeded, "{lines:?}");
                    return lines;
                }
                _ => {}
            }
        }
    };

    assert_eq!(press("builtin:hello.lua").await, ["built-in"]);
    assert_eq!(press("hello.lua").await, ["mine"], "no prefix, no built-in");
}

#[tokio::test]
async fn a_name_without_the_prefix_never_reaches_into_the_builtin_folder() {
    let mut h = Harness::new(OneTransport(Mutex::new(VecDeque::new())));
    let mut panels = scripts_panel();
    let (mut automation, _rx) = with_builtin(&h, &mut panels);
    let mut rdp = RdpSessions::default();
    let library = automation.library.clone().expect("library");
    let hooks = LibraryHooks {
        library: library.clone(),
        builtin: automation.builtin.clone(),
        scripts: automation.scripts.clone().expect("script host"),
        events: automation.events.clone(),
        gate: automation.builtin_runs.clone(),
    };
    let hook = |name: &str| ScriptHookId(name.to_owned());

    assert!(hooks.is_registered(&hook("builtin:hello.lua")));
    for name in [
        "hello.lua",
        "builtin:lib/helper.lua",
        "builtin:../library/hello.lua",
        "builtin:missing.lua",
    ] {
        assert!(!hooks.is_registered(&hook(name)), "{name}");
    }
    let _ = automation.update(
        Message::Panel(panel::Message::Run("hello.lua".to_owned())),
        &mut h.sessions,
        &mut rdp,
        &mut h.windows,
        &mut panels,
    );
    let panel = panels
        .host_mut::<ScriptsPanel>(&ScriptsPanel::panel_id())
        .expect("scripts panel");
    assert!(panel.notice().expect("refused").contains("was not started"));
    assert_eq!(panel.run_count(), 0);
}

#[tokio::test]
async fn the_button_editor_is_offered_the_builtin_names_after_the_library_ones() {
    let h = Harness::new(OneTransport(Mutex::new(VecDeque::new())));
    let mut panels = scripts_panel();
    let (automation, _rx) = with_builtin(&h, &mut panels);
    let library = automation.library.clone().expect("library");
    std::fs::write(library.root().join("mine.lua"), "").expect("user script");

    assert_eq!(
        *automation.script_names().expect("listed"),
        ["mine.lua", "builtin:hello.lua"]
    );
}

#[tokio::test]
async fn copying_a_builtin_script_lands_in_the_sysadmin_folder_of_the_library_root() {
    let mut h = Harness::new(OneTransport(Mutex::new(VecDeque::new())));
    let mut panels = scripts_panel();
    let (mut automation, _rx) = with_builtin(&h, &mut panels);
    let custom = automation.library.clone().expect("library");
    let mut rdp = RdpSessions::default();
    let mut copy = || {
        let _ = automation.update(
            Message::Panel(panel::Message::CopyBuiltin("builtin:hello.lua".to_owned())),
            &mut h.sessions,
            &mut rdp,
            &mut h.windows,
            &mut panels,
        );
        panels
            .host_mut::<ScriptsPanel>(&ScriptsPanel::panel_id())
            .and_then(|panel| panel.notice().map(str::to_owned))
            .expect("a notice")
    };

    let first = copy();
    let second = copy();

    let folder = custom.root().join("sysadmin");
    assert!(
        first.contains(&folder.join("hello.lua").display().to_string()),
        "{first}"
    );
    assert!(
        second.contains(&folder.join("hello-copy.lua").display().to_string()),
        "{second}"
    );
    assert_eq!(
        std::fs::read(folder.join("hello-copy.lua")).expect("copy"),
        b"print('built-in')"
    );
    assert!(
        !h.dir.path().join("sysadmin").exists(),
        "only the configured library root is written"
    );
}

#[tokio::test]
async fn a_failed_copy_names_the_script_and_leaves_the_library_alone() {
    let mut h = Harness::new(OneTransport(Mutex::new(VecDeque::new())));
    let mut panels = scripts_panel();
    let (mut automation, _rx) = with_builtin(&h, &mut panels);
    let library = automation.library.clone().expect("library");
    let mut rdp = RdpSessions::default();

    let _ = automation.update(
        Message::Panel(panel::Message::CopyBuiltin(
            "builtin:lib/helper.lua".to_owned(),
        )),
        &mut h.sessions,
        &mut rdp,
        &mut h.windows,
        &mut panels,
    );

    let panel = panels
        .host_mut::<ScriptsPanel>(&ScriptsPanel::panel_id())
        .expect("scripts panel");
    let notice = panel.notice().expect("a notice");
    assert!(
        notice.contains("builtin:lib/helper.lua could not be copied"),
        "{notice}"
    );
    assert!(!library.root().join("sysadmin").exists());
}

/// Plays the UI thread while a script waits for dialogs: host events go to the automation, and
/// each dialog that comes up is answered with the next list of messages once it has been on
/// screen long enough. Returns the banner of each dialog it answered.
async fn serve_dialogs(
    h: &mut Harness,
    rx: &mut mpsc::UnboundedReceiver<Event>,
    automation: &mut Automation,
    clock: &prompt::ManualClock,
    mut answers: VecDeque<Vec<prompt::Message>>,
    finished: impl Fn() -> bool,
) -> Vec<String> {
    let mut panels = Panels::default();
    let mut rdp = RdpSessions::default();
    let mut banners = Vec::new();
    let mut step = |automation: &mut Automation, message: Message| {
        let _ = automation.update(
            message,
            &mut h.sessions,
            &mut rdp,
            &mut h.windows,
            &mut panels,
        );
    };
    let served = tokio::time::timeout(Duration::from_secs(20), async {
        while !finished() {
            while let Ok(event) = rx.try_recv() {
                step(automation, Message::Event(event));
            }
            if automation.has_prompt()
                && let Some(messages) = answers.pop_front()
            {
                banners.push(automation.prompts.front_banner().expect("a dialog"));
                clock.advance(prompt::ARMING_DELAY);
                for message in messages {
                    step(automation, Message::Prompt(message));
                }
            }
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
    })
    .await;
    served.expect("the script finished");
    while let Ok(event) = rx.try_recv() {
        step(automation, Message::Event(event));
    }
    banners
}

/// An automation whose dialogs follow `clock`, a script host over an API that asks it, and the
/// events the API's calls send.
fn dialog_scripts(
    h: &Harness,
    clock: &Arc<prompt::ManualClock>,
) -> (Automation, ScriptHost, mpsc::UnboundedReceiver<Event>) {
    let (events, rx) = mpsc::unbounded_channel();
    let api = Api::open(
        h.dir.path(),
        LockedFields::default(),
        Arc::new(GuiHost::new(events, VaultSlot::default())),
    )
    .expect("api");
    let automation = Automation {
        prompts: prompt::ScriptPrompts::with_clock(clock.clone()),
        ..Automation::default()
    };
    (
        automation,
        ScriptHost::new(Arc::new(api), EngineRegistry::builtin()),
        rx,
    )
}

type RunThread = std::thread::JoinHandle<Result<(), transitus_script::api::ScriptError>>;

fn run_script(scripts: ScriptHost, path: std::path::PathBuf, log: &Arc<MemoryLog>) -> RunThread {
    let request = RunRequest {
        path,
        args: BTreeMap::new(),
        cancel: CancelToken::new(),
        log: log.clone(),
        origin: RunOrigin::default(),
    };
    std::thread::spawn(move || scripts.run(request))
}

fn output(log: &MemoryLog) -> Vec<String> {
    log.lines().into_iter().map(|(_, line)| line).collect()
}

/// End to end: a Lua script asks a confirmation and a selection, and gets what the user
/// answered in the dialogs, each under a banner naming the script.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_lua_script_gets_its_answers_from_the_dialogs() {
    let (mut h, _tab, _transport) = connected().await;
    let clock = prompt::ManualClock::new();
    let (mut automation, scripts, mut rx) = dialog_scripts(&h, &clock);
    let script = h.dir.path().join("ask.lua");
    std::fs::write(
        &script,
        r#"
        -- transitus:capabilities
        -- api = ["ui:prompt"]
        local sure = transitus.ui.confirm{ title = "Go?" }
        local where = transitus.ui.select{ options = { { value = "lab" }, { value = "prod" } } }
        print(tostring(sure.confirmed) .. " " .. where.value)
        "#,
    )
    .expect("script");
    let log = Arc::new(MemoryLog::default());
    let run = run_script(scripts, script, &log);

    let answers = VecDeque::from([
        vec![prompt::Message::Yes],
        vec![
            prompt::Message::Pick("prod".into()),
            prompt::Message::Submit,
        ],
    ]);
    let banners = serve_dialogs(&mut h, &mut rx, &mut automation, &clock, answers, || {
        run.is_finished()
    })
    .await;

    run.join().expect("run thread").expect("script ran");
    assert_eq!(output(&log), ["true prod"]);
    assert_eq!(banners, ["Script ask.lua asks", "Script ask.lua asks"]);
    assert!(!automation.has_prompt());
}

/// End to end: a JavaScript script submits a form and gets each value in its own type.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_javascript_script_gets_its_form_from_the_dialog() {
    let (mut h, _tab, _transport) = connected().await;
    let clock = prompt::ManualClock::new();
    let (mut automation, scripts, mut rx) = dialog_scripts(&h, &clock);
    let script = h.dir.path().join("form.js");
    std::fs::write(
        &script,
        r#"
        // transitus:capabilities
        // api = ["ui:prompt"]
        const answer = await transitus.ui.form({
            title: "Jump host",
            fields: [
                { name: "port", type: "integer", min: 1 },
                { name: "mode", type: "choice", choices: [{ value: "a" }, { value: "b" }] },
            ],
        });
        console.log(answer.submitted, typeof answer.values.port, answer.values.port, answer.values.mode);
        "#,
    )
    .expect("script");
    let log = Arc::new(MemoryLog::default());
    let run = run_script(scripts, script, &log);

    let answers = VecDeque::from([vec![
        prompt::Message::Edit(0, prompt::Edit::Text("22".into())),
        prompt::Message::Edit(1, prompt::Edit::Pick("b".into())),
        prompt::Message::Submit,
    ]]);
    let banners = serve_dialogs(&mut h, &mut rx, &mut automation, &clock, answers, || {
        run.is_finished()
    })
    .await;

    run.join().expect("run thread").expect("script ran");
    assert_eq!(output(&log), ["true number 22 b"]);
    assert_eq!(banners, ["Script form.js asks"]);
}

/// End to end: a JSON-RPC client, which is what the Python package is, asks for a checklist
/// through the local server and gets the checked values; its token names no script.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_local_api_client_gets_its_checklist_from_the_dialog() {
    use transitus_script::rpc::RpcClient;

    use super::local_api::test_support::{TestEndpoint, client_token};

    let (mut h, _tab, _transport) = connected().await;
    let clock = prompt::ManualClock::new();
    let mut automation = Automation::default();
    let (events, mut rx) = mpsc::unbounded_channel();
    automation.events = events;
    let mut panels = Panels::default();
    let _ = automation.open(
        h.dir.path(),
        h.dir.path(),
        &h.dir.path().join(ScriptLibrary::DIR_NAME),
        LockedFields::default(),
        PolicyBaseline::default(),
        VaultSlot::default(),
        &mut panels,
    );
    automation.prompts = prompt::ScriptPrompts::with_clock(clock.clone());
    let fixture = TestEndpoint::new();
    automation.set_local_api(fixture.local_api());
    assert_eq!(automation.sync_local_api(&h.effective, &h.locked), None);
    let token = client_token(&automation.authenticator().expect("authenticator"));
    let endpoint = fixture.endpoint.clone();
    let client = tokio::spawn(async move {
        let mut client = RpcClient::connect(&endpoint, &token).await.expect("client");
        client
            .call(
                "ui.checklist",
                serde_json::json!({
                    "options": [{ "value": "a" }, { "value": "b" }, { "value": "c" }],
                    "min": 1,
                }),
            )
            .await
    });

    let answers = VecDeque::from([vec![
        prompt::Message::Toggle(2, true),
        prompt::Message::Toggle(0, true),
        prompt::Message::Submit,
    ]]);
    let banners = serve_dialogs(&mut h, &mut rx, &mut automation, &clock, answers, || {
        client.is_finished()
    })
    .await;

    let checked = client.await.expect("client task").expect("answered");
    assert_eq!(
        checked,
        serde_json::json!({ "submitted": true, "values": ["a", "c"] })
    );
    assert_eq!(banners, ["A script asks"]);
}

/// A call that times out takes its dialog with it: dropping the host future is all it takes.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_dialog_goes_when_its_call_times_out() {
    let (mut h, _tab, _transport) = connected().await;
    let clock = prompt::ManualClock::new();
    let (mut automation, scripts, mut rx) = dialog_scripts(&h, &clock);
    let script = h.dir.path().join("late.lua");
    std::fs::write(
        &script,
        r#"
        -- transitus:capabilities
        -- api = ["ui:prompt"]
        local ok = pcall(transitus.ui.confirm, { timeout_ms = 150 })
        print(tostring(ok))
        "#,
    )
    .expect("script");
    let log = Arc::new(MemoryLog::default());
    let run = run_script(scripts, script, &log);

    // Nobody answers: the dialog is seen, then stays until the call gives up.
    let banners = serve_dialogs(
        &mut h,
        &mut rx,
        &mut automation,
        &clock,
        VecDeque::from([vec![]]),
        || run.is_finished(),
    )
    .await;

    run.join().expect("run thread").expect("script ran");
    assert_eq!(output(&log), ["false"]);
    assert_eq!(
        banners,
        ["Script late.lua asks"],
        "the dialog was on screen"
    );
    assert!(!automation.has_prompt(), "the dialog went with its call");
}

/// A request's tab picks the dialog's window; a tab that is not open, or none, leaves it to the
/// window used last.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_dialog_belongs_to_the_tab_its_request_names() {
    use transitus_script::api::{ConfirmRequest, UiPrompt};

    use crate::dialogs::home::DialogOwner;

    let (mut h, tab, _transport) = connected().await;
    let mut automation = Automation::default();
    let mut panels = Panels::default();
    let mut rdp = RdpSessions::default();
    let mut held = Vec::new();
    let cases = [
        (Some(api::TabId(tab.get())), DialogOwner::Tab(tab)),
        (Some(api::TabId(u64::MAX)), DialogOwner::Recent),
        (None, DialogOwner::Recent),
    ];

    for (id, (named, owner)) in (1..).zip(cases) {
        let (tx, rx) = tokio::sync::oneshot::channel();
        held.push(rx);
        let call = HostCall::Ui(Box::new(UiCall {
            id,
            origin: api::CallOrigin::anonymous(),
            prompt: UiPrompt::Confirm(ConfirmRequest {
                tab: named,
                ..ConfirmRequest::default()
            }),
            reply: crate::vnc::Reply::new(tx),
        }));
        let _ = automation.update(
            Message::Event(Event::Host(call)),
            &mut h.sessions,
            &mut rdp,
            &mut h.windows,
            &mut panels,
        );

        assert_eq!(automation.dialog_owner(), Some(owner), "{named:?}");
        let _ = automation.update(
            Message::Prompt(prompt::Message::Cancel),
            &mut h.sessions,
            &mut rdp,
            &mut h.windows,
            &mut panels,
        );
        assert!(!automation.has_prompt());
    }
}
