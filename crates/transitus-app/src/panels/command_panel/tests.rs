use std::collections::VecDeque;
use std::sync::Mutex;

use transitus_core::settings::ProxyMode;
use transitus_proto::lifecycle::ReconnectPolicy;
use transitus_proto::transport::ConnectTarget;

use iced::keyboard::key::Named;

use super::*;
use crate::panels::focus_probe::Probe;
use crate::panels::send_sink::{SendTabs, UserSendTabs};
use crate::panels::session_tree::{QuickConnect, QuickProtocol};
use crate::session::spec::ConnectSpec;
use crate::session::test_support::{Harness, RecordingTransport, wait_until};
use crate::session::transports::{Connector, Launch};

/// Hands each new connection its own recording transport, in the order they were made.
struct PerTab(Mutex<VecDeque<RecordingTransport>>);

impl Connector for PerTab {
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

/// A harness with `count` connected session tabs and the transport behind each.
async fn connected(count: usize) -> (Harness, Vec<TabId>, Vec<RecordingTransport>) {
    let transports: Vec<_> = (0..count).map(|_| RecordingTransport::new()).collect();
    let mut h = Harness::new(PerTab(Mutex::new(transports.iter().cloned().collect())));
    let mut tabs = Vec::new();
    for n in 0..count {
        let spec = ConnectSpec::quick(
            &QuickConnect {
                protocol: QuickProtocol::Telnet,
                username: None,
                host: format!("host{n}"),
                port: 23,
                port_typed: true,
            },
            &crate::session::spec::no_profiles(),
            &ProxyMode::System,
        )
        .expect("spec");
        let before: Vec<TabId> = h.sessions.tabs().collect();
        let _ = h
            .sessions
            .connect_spec(spec, None, &h.effective, &h.locked, &mut h.windows);
        tabs.push(
            h.sessions
                .tabs()
                .find(|tab| !before.contains(tab))
                .expect("tab"),
        );
    }
    h.pump_until(|h| tabs.iter().all(|tab| h.sessions.is_connected(*tab)))
        .await;
    (h, tabs, transports)
}

/// `tab` held by a run of `script`.
fn hold(holds: &TabHolds, tab: TabId, script: &str) {
    holds.hold(
        api::TabId(tab.get()),
        crate::automation::holds::Hold {
            run: crate::automation::panel::RunId(1),
            key: api::RunKey::generate(),
            script: script.to_owned(),
        },
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_user_send_skips_a_held_tab_and_says_so_while_the_api_sink_still_writes_to_it() {
    let (h, tabs, transports) = connected(2).await;
    let holds = TabHolds::default();
    hold(&holds, tabs[0], "wait.lua");
    let mut panel = CommandPanel::new();
    panel.prefs.confirm_threshold = QUIET_THRESHOLD;
    panel.set_open(OpenTabs::collect(&h.windows, &h.sessions).marking_held(&holds));
    let _ = panel.update(Message::TargetChosen(TargetChoice::Window));
    typed(&mut panel, "uptime");
    assert_eq!(panel.open.rows[0].blocked, Some(Refusal::Held));
    assert_eq!(panel.open.rows[1].blocked, None);
    assert_eq!(
        strings::command_blocked(Refusal::Held),
        strings::SEND_TAB_BUSY
    );

    let user = UserSendTabs::new(&h.windows, &h.sessions, &holds);
    let delivery = panel.update(Message::Send).expect("sends").deliver(&user);
    panel.delivered(delivery);

    assert_eq!(
        delivery,
        Delivery {
            sent: 1,
            failed: 0,
            skipped: 0,
            busy: 1
        }
    );
    assert!(
        panel
            .notice()
            .is_some_and(|notice| notice.ends_with(&strings::send_tabs_busy(1)))
    );
    wait_until(|| transports[1].written() == b"uptime\r").await;
    assert!(transports[0].written().is_empty());
    assert!(!user.send(tabs[0], b"direct"), "no write at all");

    let api = SendTabs::new(&h.windows, &h.sessions);
    assert!(api.send(tabs[0], b"api"));
    wait_until(|| transports[0].written() == b"api").await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_held_tab_is_no_broadcast_member_and_is_sent_to_again_once_released() {
    let (h, tabs, transports) = connected(2).await;
    let holds = TabHolds::default();
    hold(&holds, tabs[0], "wait.lua");
    let mut panel = CommandPanel::new();
    panel.prefs.confirm_threshold = QUIET_THRESHOLD;
    panel.set_open(OpenTabs::collect(&h.windows, &h.sessions).marking_held(&holds));
    let _ = panel.update(Message::TargetChosen(TargetChoice::Selected));
    for tab in &tabs {
        let _ = panel.update(Message::Selected(*tab, true));
    }

    assert_eq!(panel.member_tabs(), HashSet::from([tabs[1]]));

    holds.release_tab(api::TabId(tabs[0].get()));
    panel.set_open(OpenTabs::collect(&h.windows, &h.sessions).marking_held(&holds));
    assert_eq!(panel.member_tabs(), tabs.iter().copied().collect());
    typed(&mut panel, "go");
    let user = UserSendTabs::new(&h.windows, &h.sessions, &holds);
    let delivery = panel.update(Message::Send).expect("sends").deliver(&user);
    assert_eq!((delivery.sent, delivery.busy), (2, 0));
    wait_until(|| transports.iter().all(|t| t.written() == b"go\r")).await;
}

/// The threshold multi-tab send tests start from; they meet a prompt only when they ask for one.
const QUIET_THRESHOLD: usize = 5;

fn typed(panel: &mut CommandPanel, text: &str) {
    let _ = panel.update(Message::InputChanged(Typed(text.to_owned())));
}

fn panel_over(h: &Harness) -> CommandPanel {
    let mut panel = CommandPanel::new();
    panel.prefs.confirm_threshold = QUIET_THRESHOLD;
    panel.set_open(OpenTabs::collect(&h.windows, &h.sessions));
    panel
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_send_to_all_tabs_reaches_all_but_the_excluded_tab() {
    let (h, tabs, transports) = connected(3).await;
    let mut panel = panel_over(&h);
    let _ = panel.update(Message::TargetChosen(TargetChoice::Window));
    let _ = panel.update(Message::Excluded(tabs[1], true));
    typed(&mut panel, "uptime");

    let dispatch = panel.update(Message::Send).expect("under the threshold");
    let delivery = dispatch.deliver(&h.sessions);

    assert_eq!(
        delivery,
        Delivery {
            sent: 2,
            failed: 0,
            skipped: 0,
            busy: 0,
        }
    );
    wait_until(|| transports[0].written() == b"uptime\r" && transports[2].written() == b"uptime\r")
        .await;
    assert!(
        transports[1].written().is_empty(),
        "the excluded tab got nothing"
    );
    assert!(panel.input.is_empty(), "a sent line leaves the box");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_snapshot_names_the_current_tab_and_the_tab_in_view() {
    let (h, tabs, _transports) = connected(3).await;
    let open = OpenTabs::collect(&h.windows, &h.sessions);

    assert_eq!(open.context.window_tabs, tabs);
    assert_eq!(open.rows.len(), 3);
    // One tile, so one tab is showing, and it is the current one.
    assert_eq!(open.context.view_tabs.len(), 1);
    assert_eq!(
        open.context.current,
        open.context.view_tabs.first().copied()
    );
    assert!(tabs.contains(&open.context.view_tabs[0]));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn raw_keys_are_written_without_the_line_ending_a_line_gets() {
    let (h, _tabs, transports) = connected(1).await;
    let mut panel = panel_over(&h);
    let _ = panel.update(Message::RawToggled(true));
    typed(&mut panel, "ls");
    let raw = panel.update(Message::Send).expect("sends");
    assert_eq!(raw.deliver(&h.sessions).sent, 1);
    wait_until(|| transports[0].written() == b"ls").await;

    let _ = panel.update(Message::RawToggled(false));
    let _ = panel.update(Message::EndingChosen(LineEnding::CrLf));
    typed(&mut panel, "ls");
    let line = panel.update(Message::Send).expect("sends");
    assert_eq!(line.deliver(&h.sessions).sent, 1);

    wait_until(|| transports[0].written() == b"lsls\r\n").await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_raw_key_token_writes_its_bytes_to_every_target() {
    let (h, _tabs, transports) = connected(2).await;
    let mut panel = panel_over(&h);
    let _ = panel.update(Message::TargetChosen(TargetChoice::Window));
    let _ = panel.update(Message::RawToggled(true));
    typed(&mut panel, "{key:ctrl-c}q{{");

    let delivery = panel
        .update(Message::Send)
        .expect("sends")
        .deliver(&h.sessions);

    assert_eq!(
        delivery,
        Delivery {
            sent: 2,
            failed: 0,
            skipped: 0,
            busy: 0,
        }
    );
    wait_until(|| transports.iter().all(|t| t.written() == b"\x03q{")).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn raw_text_that_cannot_be_read_sends_nothing() {
    let (h, _tabs, transports) = connected(1).await;
    let mut panel = panel_over(&h);
    let _ = panel.update(Message::RawToggled(true));
    typed(&mut panel, "{key:nope}");

    assert!(panel.raw_problem().is_some());
    assert!(panel.update(Message::Send).is_none());
    assert_eq!(
        panel.input.as_str(),
        "{key:nope}",
        "the text stays to be fixed"
    );

    typed(&mut panel, "{key:esc}");
    let fixed = panel.update(Message::Send).expect("sends once readable");
    assert_eq!(fixed.deliver(&h.sessions).sent, 1);
    wait_until(|| transports[0].written() == b"\x1b").await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_line_may_contain_braces_in_line_mode() {
    let (h, _tabs, transports) = connected(1).await;
    let mut panel = panel_over(&h);
    typed(&mut panel, "echo {a}");

    let dispatch = panel.update(Message::Send).expect("sends");

    assert_eq!(dispatch.deliver(&h.sessions).sent, 1);
    wait_until(|| transports[0].written() == b"echo {a}\r").await;
}

#[test]
fn a_clicked_send_button_sends_once_and_space_does_not_send_again() {
    let (mut panel, ..) = fake_tabs(1);
    typed(&mut panel, "x");
    let mut probe = Probe::new(panel.send_button());

    let click = [
        iced::Event::Mouse(iced::mouse::Event::ButtonPressed(iced::mouse::Button::Left)),
        iced::Event::Mouse(iced::mouse::Event::ButtonReleased(
            iced::mouse::Button::Left,
        )),
    ];
    let clicked = probe.send_at(&click, iced::Point::new(8.0, 8.0));
    assert_eq!(format!("{clicked:?}"), "[Send]");
    assert!(
        probe.tap(Named::Space).is_empty(),
        "Space does not repeat it"
    );

    // Tab then Space still sends.
    probe.apply(iced::widget::operation::focus_next::<()>());
    assert_eq!(format!("{:?}", probe.tap(Named::Space)), "[Send]");
}

#[test]
fn key_chips_add_tokens_after_the_text_and_the_result_sends() {
    let (mut panel, ..) = fake_tabs(1);
    let _ = panel.update(Message::RawToggled(true));
    typed(&mut panel, "x");

    let tapped = Probe::new(panel.content()).activate_each(Named::Space);
    let keys: Vec<KeyToken> = tapped
        .into_iter()
        .flatten()
        .filter_map(|message| match message {
            Message::InsertKey(key) => Some(key),
            _ => None,
        })
        .collect();
    assert_eq!(
        keys,
        [
            KeyToken::Esc,
            KeyToken::Tab,
            KeyToken::Ctrl('c'),
            KeyToken::Ctrl('d'),
            KeyToken::Ctrl('z'),
            KeyToken::Up,
            KeyToken::Down,
            KeyToken::Enter,
        ],
        "the keyboard reaches every chip, in order"
    );

    for key in keys {
        let _ = panel.update(Message::InsertKey(key));
    }
    assert_eq!(
        panel.input.as_str(),
        "x{key:esc}{key:tab}{key:ctrl-c}{key:ctrl-d}{key:ctrl-z}{key:up}{key:down}{key:enter}"
    );
    assert!(panel.raw_problem().is_none());
    let sent = panel.update(Message::Send).expect("sends");
    assert_eq!(sent.bytes, b"x\x1b\t\x03\x04\x1a\x1b[A\x1b[B\r");
}

#[test]
fn a_key_chip_goes_in_at_the_caret_and_replaces_a_selection() {
    let (mut panel, ..) = fake_tabs(1);
    let _ = panel.update(Message::RawToggled(true));
    let edit = |panel: &mut CommandPanel, action| {
        let _ = panel.update(Message::Edit(EditAction(action)));
    };
    let chip = |panel: &mut CommandPanel, key| {
        let _ = panel.update(Message::InsertKey(key));
    };

    chip(&mut panel, KeyToken::Tab);
    assert_eq!(
        panel.input.as_str(),
        "{key:tab}",
        "an empty box gets the token"
    );

    typed(&mut panel, "ls  -l");
    for _ in 0..4 {
        edit(
            &mut panel,
            text_editor::Action::Move(text_editor::Motion::Left),
        );
    }
    chip(&mut panel, KeyToken::Esc);
    assert_eq!(panel.input.as_str(), "ls{key:esc}  -l");

    edit(&mut panel, text_editor::Action::SelectAll);
    chip(&mut panel, KeyToken::Ctrl('c'));
    assert_eq!(panel.input.as_str(), "{key:ctrl-c}");
    let sent = panel.update(Message::Send).expect("sends");
    assert_eq!(sent.bytes, b"\x03");
}

#[test]
fn chips_show_only_in_raw_mode_and_an_unreadable_input_disables_send() {
    let (mut panel, ..) = fake_tabs(1);
    let tap = |panel: &CommandPanel| -> Vec<Message> {
        Probe::new(panel.content())
            .activate_each(Named::Space)
            .into_iter()
            .flatten()
            .collect()
    };
    let has = |messages: &[Message], wanted: &dyn Fn(&Message) -> bool| messages.iter().any(wanted);
    let is_insert = |m: &Message| matches!(m, Message::InsertKey(_));
    let is_send = |m: &Message| matches!(m, Message::Send);

    assert!(!has(&tap(&panel), &is_insert), "no chips in line mode");
    let _ = panel.update(Message::RawToggled(true));
    typed(&mut panel, "{key:up}");
    let readable = tap(&panel);
    assert!(has(&readable, &is_insert));
    assert!(has(&readable, &is_send));

    typed(&mut panel, "{key:up");
    assert!(
        !has(&tap(&panel), &is_send),
        "Send cannot be reached while the text is unreadable"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_tab_that_is_not_connected_is_reported_not_written_to() {
    let (mut h, tabs, transports) = connected(2).await;
    h.sessions.disconnect(tabs[1]);
    let mut panel = panel_over(&h);
    let _ = panel.update(Message::TargetChosen(TargetChoice::Window));
    typed(&mut panel, "x");

    let delivery = panel
        .update(Message::Send)
        .expect("sends")
        .deliver(&h.sessions);

    assert_eq!(
        delivery,
        Delivery {
            sent: 1,
            failed: 1,
            skipped: 0,
            busy: 0,
        }
    );
    wait_until(|| transports[0].written() == b"x\r").await;
}

/// A panel over `count` fake session tabs with saved-session ids, no sessions behind them.
fn fake_tabs(count: u64) -> (CommandPanel, Vec<TabId>, Vec<SessionId>) {
    let tabs: Vec<TabId> = (1..=count).map(TabId::test).collect();
    let sessions: Vec<SessionId> = tabs.iter().map(|_| SessionId::random()).collect();
    let open = OpenTabs {
        rows: tabs
            .iter()
            .map(|id| TabRow {
                id: *id,
                title: "tab".to_owned(),
                kind: TabKind::Terminal,
                blocked: None,
            })
            .collect(),
        context: TargetContext {
            current: tabs.first().copied(),
            window_tabs: tabs.clone(),
            view_tabs: tabs.clone(),
            saved_sessions: tabs.iter().copied().zip(sessions.iter().copied()).collect(),
        },
    };
    let mut panel = CommandPanel::new();
    panel.prefs.confirm_threshold = QUIET_THRESHOLD;
    panel.set_open(open);
    let _ = panel.update(Message::TargetChosen(TargetChoice::Window));
    (panel, tabs, sessions)
}

/// A sink over fake tabs: terminal tabs record bytes, VNC tabs record what they were typed.
#[derive(Default)]
struct FakeSink {
    kinds: std::collections::HashMap<TabId, TabKind>,
    refusals: std::collections::HashMap<TabId, Refusal>,
    /// How many characters every VNC tab reports as keyless.
    skipped: usize,
    bytes: std::cell::RefCell<Vec<(TabId, Vec<u8>)>>,
    typed: std::cell::RefCell<Vec<(TabId, Vec<Piece<'static>>)>>,
}

impl FakeSink {
    fn over(panel: &CommandPanel) -> Self {
        Self {
            kinds: panel.open.rows.iter().map(|r| (r.id, r.kind)).collect(),
            ..Self::default()
        }
    }

    fn bytes_of(&self, tab: TabId) -> Vec<u8> {
        let bytes = self.bytes.borrow();
        bytes
            .iter()
            .filter(|(to, _)| *to == tab)
            .flat_map(|(_, bytes)| bytes.clone())
            .collect()
    }

    fn typed_to(&self, tab: TabId) -> Vec<Piece<'static>> {
        let typed = self.typed.borrow();
        typed
            .iter()
            .filter(|(to, _)| *to == tab)
            .flat_map(|(_, pieces)| pieces.clone())
            .collect()
    }
}

impl SendSink for FakeSink {
    fn kind(&self, tab: TabId) -> Option<TabKind> {
        self.kinds.get(&tab).copied()
    }

    fn send(&self, tab: TabId, bytes: &[u8]) -> bool {
        self.bytes.borrow_mut().push((tab, bytes.to_vec()));
        true
    }

    fn type_pieces(&self, tab: TabId, pieces: &[Piece<'_>]) -> Result<usize, Refusal> {
        if let Some(refusal) = self.refusals.get(&tab) {
            return Err(*refusal);
        }
        let owned = pieces.iter().cloned().map(Piece::into_owned).collect();
        self.typed.borrow_mut().push((tab, owned));
        Ok(self.skipped)
    }

    fn session(&self, _tab: TabId) -> Option<crate::panels::button_bar_panel::ActiveSession> {
        None
    }
}

/// Three fake tabs for the window target; the second is a VNC tab.
fn mixed_tabs() -> (CommandPanel, Vec<TabId>, Vec<SessionId>) {
    let (mut panel, tabs, sessions) = fake_tabs(3);
    let mut open = panel.open.clone();
    open.rows[1].kind = TabKind::Vnc;
    panel.set_open(open);
    (panel, tabs, sessions)
}

#[test]
fn a_line_is_written_to_terminal_tabs_and_typed_into_vnc_tabs() {
    let (mut panel, tabs, _) = mixed_tabs();
    let _ = panel.update(Message::EndingChosen(LineEnding::Lf));
    typed(&mut panel, "ls");
    let sink = FakeSink::over(&panel);

    let delivery = panel.update(Message::Send).expect("sends").deliver(&sink);

    assert_eq!(
        delivery,
        Delivery {
            sent: 3,
            failed: 0,
            skipped: 0,
            busy: 0,
        }
    );
    assert_eq!(sink.bytes_of(tabs[0]), b"ls\n");
    assert_eq!(sink.bytes_of(tabs[2]), b"ls\n");
    assert!(sink.bytes_of(tabs[1]).is_empty(), "a desktop gets no bytes");
    assert_eq!(
        sink.typed_to(tabs[1]),
        [Piece::Text("ls".into()), Piece::Key(KeyToken::Enter)],
        "the line ending is an Enter press"
    );
    assert!(sink.typed_to(tabs[0]).is_empty());
}

#[test]
fn raw_key_tokens_are_bytes_for_terminals_and_key_presses_for_vnc_tabs() {
    let (mut panel, tabs, _) = mixed_tabs();
    let _ = panel.update(Message::RawToggled(true));
    typed(&mut panel, "{key:ctrl-c}q");
    let sink = FakeSink::over(&panel);

    let delivery = panel.update(Message::Send).expect("sends").deliver(&sink);

    assert_eq!(delivery.sent, 3);
    assert_eq!(sink.bytes_of(tabs[0]), b"\x03q");
    assert_eq!(
        sink.typed_to(tabs[1]),
        [Piece::Key(KeyToken::Ctrl('c')), Piece::Text("q".into())]
    );
}

#[test]
fn a_group_with_an_ssh_and_a_vnc_member_delivers_to_both_with_the_right_encoding() {
    let (mut panel, tabs, _) = mixed_tabs();
    saved_group(&mut panel, &tabs, &[0, 1], "mixed");
    assert!(matches!(panel.choice, TargetChoice::Group(..)));
    typed(&mut panel, "uptime");
    let sink = FakeSink::over(&panel);

    let delivery = panel.update(Message::Send).expect("sends").deliver(&sink);

    assert_eq!(
        delivery,
        Delivery {
            sent: 2,
            failed: 0,
            skipped: 0,
            busy: 0,
        }
    );
    assert_eq!(sink.bytes_of(tabs[0]), b"uptime\r");
    assert_eq!(
        sink.typed_to(tabs[1]),
        [Piece::Text("uptime".into()), Piece::Key(KeyToken::Enter)]
    );
    assert!(sink.bytes_of(tabs[2]).is_empty() && sink.typed_to(tabs[2]).is_empty());
}

#[test]
fn a_vnc_tab_that_refuses_counts_as_failed_and_keyless_characters_are_reported() {
    let (mut panel, tabs, _) = mixed_tabs();
    let _ = panel.update(Message::TargetChosen(TargetChoice::Window));
    typed(&mut panel, "x");
    let mut sink = FakeSink::over(&panel);
    sink.refusals.insert(tabs[1], Refusal::ViewOnly);
    let dispatch = panel.update(Message::Send).expect("sends");

    let delivery = dispatch.deliver(&sink);

    assert_eq!(
        delivery,
        Delivery {
            sent: 2,
            failed: 1,
            skipped: 0,
            busy: 0,
        }
    );
    assert!(sink.typed_to(tabs[1]).is_empty());

    sink.refusals.clear();
    sink.skipped = 2;
    let delivery = dispatch.deliver(&sink);
    assert_eq!(
        delivery,
        Delivery {
            sent: 3,
            failed: 0,
            skipped: 2,
            busy: 0,
        }
    );
    panel.delivered(delivery);
    let notice = panel.notice().expect("a notice");
    assert!(
        notice.contains(&strings::desktop_keys_skipped(2)),
        "{notice}"
    );
}

#[test]
fn the_confirmation_names_typed_keys_only_when_a_vnc_tab_is_a_target() {
    let (mut panel, _tabs, _) = mixed_tabs();
    panel.prefs.confirm_threshold = 1;
    typed(&mut panel, "reboot");

    assert!(panel.update(Message::Send).is_none());
    let pending = pending_send(&panel);
    assert_eq!((pending.targets.len(), pending.desktops), (3, 1));
    assert!(strings::command_confirm(3, 1).contains(strings::DESKTOP_TYPED_KEYS_HINT));
    assert!(!strings::command_confirm(3, 0).contains(strings::DESKTOP_TYPED_KEYS_HINT));
    drop(panel.content());
    assert!(panel.update(Message::Confirm).is_some());

    let (mut terminals, ..) = fake_tabs(3);
    terminals.prefs.confirm_threshold = 1;
    typed(&mut terminals, "reboot");
    assert!(terminals.update(Message::Send).is_none());
    assert_eq!(pending_send(&terminals).desktops, 0);
}

fn pending_send(panel: &CommandPanel) -> &Dispatch {
    match panel.pending.as_ref() {
        Some(Question::Send(dispatch)) => dispatch,
        _ => panic!("a send waits for its answer"),
    }
}

#[test]
fn an_rdp_tab_among_the_targets_is_typed_into_and_counts_as_a_desktop() {
    let (mut panel, tabs, _) = fake_tabs(3);
    let mut open = panel.open.clone();
    open.rows[1].kind = TabKind::Rdp;
    panel.set_open(open);
    panel.prefs.confirm_threshold = 1;
    let _ = panel.update(Message::EndingChosen(LineEnding::Lf));
    typed(&mut panel, "ls");
    let sink = FakeSink::over(&panel);

    assert!(panel.update(Message::Send).is_none(), "above the threshold");
    assert_eq!(pending_send(&panel).desktops, 1);
    let delivery = panel
        .update(Message::Confirm)
        .expect("confirmed")
        .deliver(&sink);

    assert_eq!(
        delivery,
        Delivery {
            sent: 3,
            failed: 0,
            skipped: 0,
            busy: 0,
        }
    );
    assert!(sink.bytes_of(tabs[1]).is_empty(), "a desktop gets no bytes");
    assert_eq!(
        sink.typed_to(tabs[1]),
        [Piece::Text("ls".into()), Piece::Key(KeyToken::Enter)]
    );
    assert_eq!(sink.bytes_of(tabs[0]), b"ls\n");
}

#[test]
fn a_vnc_tab_that_cannot_be_typed_into_is_listed_with_the_reason_but_is_no_target() {
    let (mut panel, tabs, _) = mixed_tabs();
    let mut open = panel.open.clone();
    open.rows[1].blocked = Some(Refusal::ViewOnly);
    open.context.window_tabs.retain(|tab| *tab != tabs[1]);
    panel.set_open(open);

    assert_eq!(panel.targets(), [tabs[0], tabs[2]]);
    let toggles: Vec<Message> = Probe::new(panel.content())
        .activate_each(Named::Space)
        .into_iter()
        .flatten()
        .collect();
    let count = |wanted: &dyn Fn(&Message) -> bool| toggles.iter().filter(|m| wanted(m)).count();
    assert_eq!(count(&|m| matches!(m, Message::Selected(..))), 2);
    assert_eq!(count(&|m| matches!(m, Message::Excluded(..))), 2);
    assert!(!strings::command_blocked(Refusal::ViewOnly).is_empty());
}

#[test]
fn a_send_above_the_threshold_waits_for_confirmation_and_one_below_does_not() {
    let (mut panel, _tabs, _) = fake_tabs(3);
    panel.prefs.confirm_threshold = 2;
    typed(&mut panel, "reload");

    assert!(
        panel.update(Message::Send).is_none(),
        "3 targets is above 2"
    );
    assert!(panel.pending.is_some());
    assert_eq!(
        panel.input.as_str(),
        "reload",
        "nothing was sent or cleared"
    );
    drop(panel.content());

    let confirmed = panel.update(Message::Confirm).expect("confirmed");
    assert_eq!(confirmed.targets.len(), 3);
    assert_eq!(confirmed.bytes, b"reload\r");
    assert!(panel.pending.is_none());
    assert!(
        panel.update(Message::Confirm).is_none(),
        "nothing left to confirm"
    );

    panel.prefs.confirm_threshold = 3;
    typed(&mut panel, "reload");
    assert!(
        panel.update(Message::Send).is_some(),
        "3 targets is not above 3"
    );
}

#[test]
fn at_the_default_a_send_to_two_tabs_asks_and_to_one_does_not_and_zero_never_asks() {
    let (mut panel, ..) = fake_tabs(3);
    panel.prefs = transitus_core::broadcast::BroadcastPrefs::default();
    let _ = panel.update(Message::TargetChosen(TargetChoice::Current));
    typed(&mut panel, "reload");
    assert!(panel.update(Message::Send).is_some(), "one target");

    let _ = panel.update(Message::TargetChosen(TargetChoice::Window));
    typed(&mut panel, "reload");
    assert!(panel.update(Message::Send).is_none(), "three targets ask");
    assert!(panel.pending.is_some());
    let _ = panel.update(Message::Cancel);

    panel.prefs.confirm_threshold = 0;
    typed(&mut panel, "reload");
    assert!(panel.update(Message::Send).is_some(), "zero never asks");
    assert!(panel.pending.is_none());
}

#[test]
fn a_threshold_of_zero_is_saved() {
    let (mut panel, _dir, config) = stored_panel();

    panel.set_defaults(SendDefaults {
        ending: LineEnding::Cr,
        threshold: 0,
    });

    assert!(saved_prefs(&config).contains("confirm_threshold = 0"));
}

#[test]
fn the_confirmation_is_a_popup_over_the_window_and_cancel_is_its_safe_default() {
    use crate::dialogs::keys::harness::Ui;
    use crate::panels::focus_probe::named;

    let (mut panel, _tabs, _) = fake_tabs(3);
    panel.prefs.confirm_threshold = 1;
    typed(&mut panel, "reload");
    let stops = |panel: &CommandPanel| Ui::new(panel.content()).focusables().len();
    let before = stops(&panel);
    assert!(panel.confirm_popup().is_none());

    assert!(panel.update(Message::Send).is_none());
    assert!(panel.is_asking());
    assert_eq!(stops(&panel), before, "the panel grows no row");

    let mut probe = Probe::new(panel.confirm_popup().expect("asks").view());
    assert_eq!(probe.apply(CommandPanel::question_focus()), 1);
    assert_eq!(probe.focused(), Some(named(popup::focus_id(CONFIRM_POPUP))));
    drop(probe);

    let mut ui = Ui::new(panel.confirm_popup().expect("asks").view());
    ui.focus(popup::focus_id(CONFIRM_POPUP));
    let sent = ui.tap(Named::Enter);
    assert!(matches!(sent.as_slice(), [Message::Cancel]), "{sent:?}");
    ui.tab();
    let sent = ui.tap(Named::Enter);
    assert!(matches!(sent.as_slice(), [Message::Confirm]), "{sent:?}");
    let sent = ui.send(
        &[crate::dialogs::keys::harness::press(Named::Escape, false)],
        None,
    );
    assert!(matches!(sent.as_slice(), [Message::Cancel]), "{sent:?}");
}

#[test]
fn a_pending_send_is_dropped_when_anything_else_happens() {
    let (mut panel, _tabs, _) = fake_tabs(3);
    panel.prefs.confirm_threshold = 1;
    typed(&mut panel, "old");
    assert!(panel.update(Message::Send).is_none());

    typed(&mut panel, "new");

    assert!(panel.pending.is_none());
    assert!(
        panel.update(Message::Confirm).is_none(),
        "the old line cannot go out"
    );
}

#[test]
fn a_tab_in_the_selected_target_is_a_member_until_excluded() {
    let (mut panel, tabs, _) = fake_tabs(3);
    let _ = panel.update(Message::TargetChosen(TargetChoice::Selected));
    let _ = panel.update(Message::Selected(tabs[0], true));
    let _ = panel.update(Message::Selected(tabs[2], true));
    assert_eq!(panel.targets(), [tabs[0], tabs[2]]);

    let _ = panel.update(Message::Excluded(tabs[0], true));
    assert_eq!(panel.targets(), [tabs[2]]);

    let mut open = panel.open.clone();
    open.context.window_tabs.retain(|tab| *tab != tabs[2]);
    panel.set_open(open);
    assert!(
        panel.targets().is_empty(),
        "a closed tab is dropped from the set"
    );
}

#[test]
fn only_a_picked_set_of_tabs_is_marked_as_receiving() {
    let (mut panel, tabs, _) = fake_tabs(3);
    let marked = |panel: &CommandPanel| {
        let mut ids: Vec<TabId> = panel.member_tabs().into_iter().collect();
        ids.sort();
        ids
    };

    for choice in [
        TargetChoice::Current,
        TargetChoice::Window,
        TargetChoice::Tiles,
    ] {
        let _ = panel.update(Message::TargetChosen(choice));
        assert!(marked(&panel).is_empty(), "no one picked a set");
    }

    let _ = panel.update(Message::TargetChosen(TargetChoice::Selected));
    assert!(
        marked(&panel).is_empty(),
        "an empty selection marks nothing"
    );

    let _ = panel.update(Message::Selected(tabs[0], true));
    let _ = panel.update(Message::Selected(tabs[2], true));
    assert_eq!(marked(&panel), [tabs[0], tabs[2]]);

    let _ = panel.update(Message::Excluded(tabs[0], true));
    assert_eq!(marked(&panel), [tabs[2]], "an excluded tab is not marked");

    let _ = panel.update(Message::TargetChosen(TargetChoice::Window));
    let _ = panel.update(Message::GroupNameChanged("all".to_owned()));
    let _ = panel.update(Message::SaveGroup);
    assert!(matches!(panel.choice, TargetChoice::Group(..)));
    assert_eq!(marked(&panel), [tabs[1], tabs[2]], "a group marks its tabs");
}

#[test]
fn history_and_groups_survive_closing_the_panel_and_a_restart() {
    let dir = tempfile::tempdir().expect("tempdir");
    let (config, data) = (dir.path().join("config"), dir.path().join("data"));
    let (mut panel, tabs, sessions) = fake_tabs(3);
    panel.open(&config, &data);
    let _ = panel.update(Message::TargetChosen(TargetChoice::Selected));
    let _ = panel.update(Message::Selected(tabs[0], true));
    let _ = panel.update(Message::Selected(tabs[1], true));
    let _ = panel.update(Message::GroupNameChanged("core".to_owned()));
    let _ = panel.update(Message::SaveGroup);
    typed(&mut panel, "show clock");
    assert!(panel.update(Message::Send).is_some());

    // Closing and reopening the panel only hides it.
    let _ = PanelHost::<crate::app::Message>::visibility_changed(&mut panel, false);
    let _ = PanelHost::<crate::app::Message>::visibility_changed(&mut panel, true);
    assert_eq!(panel.prefs.history.entries(), ["show clock"]);

    // A new run: tab ids differ, session ids do not.
    let mut again = CommandPanel::new();
    again.open(&config, &data);
    assert_eq!(again.prefs.history.entries(), ["show clock"]);
    let group = again.groups.first().expect("the group came back").clone();
    assert_eq!(group.name, "core");
    assert_eq!(group.session_ids, [sessions[0], sessions[1]]);
    let new_tabs: Vec<TabId> = (10..13).map(TabId::test).collect();
    again.set_open(OpenTabs {
        rows: Vec::new(),
        context: TargetContext {
            current: None,
            window_tabs: new_tabs.clone(),
            view_tabs: Vec::new(),
            saved_sessions: vec![
                (new_tabs[0], sessions[2]),
                (new_tabs[1], sessions[1]),
                (new_tabs[2], sessions[0]),
            ],
        },
    });
    let _ = again.update(Message::TargetChosen(TargetChoice::Group(
        group.id, group.name,
    )));
    assert_eq!(again.targets(), [new_tabs[1], new_tabs[2]]);

    let reopened = || {
        let mut panel = CommandPanel::new();
        panel.open(&config, &data);
        panel
    };

    let _ = again.update(Message::DeleteGroup);
    assert!(again.is_asking());
    assert_eq!(reopened().groups.len(), 1, "asking deletes nothing");

    let _ = again.update(Message::Cancel);
    assert!(!again.is_asking());
    assert_eq!(reopened().groups.len(), 1, "cancelling keeps the group");
    assert!(matches!(again.choice, TargetChoice::Group(..)));

    let _ = again.update(Message::DeleteGroup);
    let _ = again.update(Message::Confirm);
    assert!(!again.is_asking());
    assert!(
        reopened().groups.is_empty(),
        "a deleted group stays deleted"
    );
    assert!(matches!(again.choice, TargetChoice::Current));
}

#[test]
fn deleting_a_group_needs_one_chosen_and_names_it_in_the_question() {
    let (mut panel, tabs, _) = fake_tabs(2);
    let _ = panel.update(Message::DeleteGroup);
    assert!(!panel.is_asking(), "no group is chosen");

    saved_group(&mut panel, &tabs, &[0], "core");
    let _ = panel.update(Message::DeleteGroup);
    assert!(panel.is_asking());
    assert!(panel.confirm_popup().is_some());
    assert!(strings::command_delete_group_confirm("core").contains("core"));

    typed(&mut panel, "x");
    assert!(!panel.is_asking(), "anything else drops the question");
    assert_eq!(panel.groups.len(), 1);
    assert!(panel.update(Message::Confirm).is_none());
    assert_eq!(
        panel.groups.len(),
        1,
        "a dropped question cannot be confirmed"
    );
}

fn saved_prefs(config: &Path) -> String {
    std::fs::read_to_string(config.join(PREFS_FILE)).expect("the prefs file")
}

fn send_line(panel: &mut CommandPanel, line: &str) {
    typed(panel, line);
    assert!(panel.update(Message::Send).is_some());
}

/// A panel with its files in a temporary folder; the folder and the config path come back.
fn stored_panel() -> (CommandPanel, tempfile::TempDir, std::path::PathBuf) {
    let dir = tempfile::tempdir().expect("tempdir");
    let config = dir.path().join("config");
    let (mut panel, ..) = fake_tabs(1);
    panel.open(&config, &dir.path().join("data"));
    (panel, dir, config)
}

#[test]
fn new_defaults_are_saved_and_come_back_after_a_restart() {
    let (mut panel, _dir, config) = stored_panel();
    let defaults = SendDefaults {
        ending: LineEnding::CrLf,
        threshold: 9,
    };

    panel.set_defaults(defaults);

    assert_eq!(panel.defaults(), defaults);
    let saved = saved_prefs(&config);
    assert!(saved.contains("CrLf"), "{saved}");
    assert!(saved.contains("confirm_threshold = 9"), "{saved}");
    let mut again = CommandPanel::new();
    again.open(&config, &config);
    assert_eq!(again.defaults(), defaults);
    assert_eq!(again.mode(), SendMode::Line(LineEnding::CrLf));
}

#[test]
fn the_threshold_is_a_whole_number_from_0_to_1000() {
    for (text, expected) in [
        ("0", Some(0)),
        ("1", Some(1)),
        (" 1000 ", Some(1000)),
        ("1001", None),
        ("-3", None),
        ("2.5", None),
        ("many", None),
        ("", None),
    ] {
        assert_eq!(SendDefaults::parse_threshold(text), expected, "{text:?}");
    }
}

#[test]
fn with_recording_off_a_sent_line_is_never_written_to_the_file() {
    let (mut panel, _dir, config) = stored_panel();
    send_line(&mut panel, "show clock");
    assert!(saved_prefs(&config).contains("show clock"));

    let _ = panel.update(Message::RecordToggled(false));
    assert!(
        !saved_prefs(&config).contains("show clock"),
        "turning recording off clears what was saved"
    );
    send_line(&mut panel, "hunter2");
    let _ = panel.update(Message::Recall(RecallStep::Older));

    assert!(!saved_prefs(&config).contains("hunter2"));
    assert!(panel.prefs.history.entries().is_empty());
    assert_eq!(panel.input.as_str(), "", "there is nothing to recall");

    let mut again = CommandPanel::new();
    again.open(&config, &config.join("data"));
    assert!(!again.prefs.record_history, "the switch is remembered");

    let _ = panel.update(Message::RecordToggled(true));
    send_line(&mut panel, "uptime");
    assert!(saved_prefs(&config).contains("uptime"));
}

#[test]
fn raw_sends_follow_the_same_recording_rules() {
    let (mut panel, _dir, config) = stored_panel();
    let _ = panel.update(Message::RawToggled(true));
    send_line(&mut panel, "q");
    assert_eq!(panel.prefs.history.entries(), ["q"]);

    let _ = panel.update(Message::RecordToggled(false));
    send_line(&mut panel, "secret");
    assert!(!saved_prefs(&config).contains("secret"));
}

#[test]
fn do_not_record_applies_to_one_send_and_is_not_saved() {
    let (mut panel, _dir, config) = stored_panel();
    let _ = panel.update(Message::NoRecordToggled(true));
    send_line(&mut panel, "hunter2");

    assert!(!panel.skip_record, "the flag resets after the send");
    assert!(panel.prefs.history.entries().is_empty());
    send_line(&mut panel, "uptime");

    let saved = saved_prefs(&config);
    assert!(!saved.contains("hunter2"));
    assert!(saved.contains("uptime"), "the next line is recorded again");
    assert!(!saved.contains("skip"), "the flag lives in memory only");
}

#[test]
fn do_not_record_waits_through_a_confirmation_and_resets_after_it() {
    let (mut panel, _tabs, _) = fake_tabs(3);
    panel.prefs.confirm_threshold = 1;
    panel.skip_record = true;
    typed(&mut panel, "hunter2");
    assert!(panel.update(Message::Send).is_none());
    assert!(panel.skip_record, "an unsent line has not used the flag");

    assert!(panel.update(Message::Confirm).is_some());

    assert!(!panel.skip_record);
    assert!(panel.prefs.history.entries().is_empty());
}

#[test]
fn clearing_the_history_empties_the_file_only_once_confirmed() {
    let (mut panel, _dir, config) = stored_panel();
    send_line(&mut panel, "show clock");

    let _ = panel.update(Message::ClearHistory);
    assert!(panel.is_asking());
    assert!(saved_prefs(&config).contains("show clock"));
    assert_eq!(panel.prefs.history.entries(), ["show clock"]);

    let _ = panel.update(Message::Cancel);
    assert!(!panel.is_asking());
    assert!(saved_prefs(&config).contains("show clock"));

    let _ = panel.update(Message::ClearHistory);
    assert!(panel.update(Message::Confirm).is_none());
    assert!(!panel.is_asking());
    assert!(!saved_prefs(&config).contains("show clock"));
    assert!(panel.prefs.history.entries().is_empty());
}

#[test]
fn typing_after_clear_history_drops_the_question_and_an_empty_history_asks_nothing() {
    let (mut panel, _dir, config) = stored_panel();
    let _ = panel.update(Message::ClearHistory);
    assert!(!panel.is_asking(), "nothing to clear");

    send_line(&mut panel, "show clock");
    let _ = panel.update(Message::ClearHistory);
    assert!(panel.confirm_popup().is_some());
    typed(&mut panel, "x");

    assert!(!panel.is_asking());
    let _ = panel.update(Message::Confirm);
    assert!(saved_prefs(&config).contains("show clock"));
}

#[test]
fn every_question_focuses_its_popup_and_defaults_to_cancel() {
    use crate::dialogs::keys::harness::Ui;
    use crate::panels::focus_probe::named;

    let (mut panel, tabs, _) = fake_tabs(2);
    send_line(&mut panel, "show clock");
    saved_group(&mut panel, &tabs, &[0], "core");
    let _ = panel.update(Message::TargetChosen(TargetChoice::Group(
        panel.groups[0].id,
        "core".to_owned(),
    )));
    for question in [Message::ClearHistory, Message::DeleteGroup] {
        let _ = panel.update(question);
        assert!(panel.is_asking());
        let mut probe = Probe::new(panel.confirm_popup().expect("asks").view());
        assert_eq!(probe.apply(CommandPanel::question_focus()), 1);
        assert_eq!(probe.focused(), Some(named(popup::focus_id(CONFIRM_POPUP))));
        drop(probe);

        let mut ui = Ui::new(panel.confirm_popup().expect("asks").view());
        ui.focus(popup::focus_id(CONFIRM_POPUP));
        assert!(matches!(ui.tap(Named::Enter).as_slice(), [Message::Cancel]));
        drop(ui);
        let _ = panel.update(Message::Cancel);
    }
    assert!(strings::command_clear_history_confirm(1).contains("1 remembered line "));
    assert!(strings::command_clear_history_confirm(2).contains("2 remembered lines"));
}

#[test]
fn up_and_down_recall_lines_and_hand_back_the_draft() {
    let (mut panel, ..) = fake_tabs(1);
    send_line(&mut panel, "first");
    send_line(&mut panel, "second");
    typed(&mut panel, "dra");

    let _ = panel.update(Message::Recall(RecallStep::Older));
    assert_eq!(panel.input.as_str(), "second");
    let _ = panel.update(Message::Recall(RecallStep::Older));
    assert_eq!(panel.input.as_str(), "first");
    let _ = panel.update(Message::Recall(RecallStep::Newer));
    let _ = panel.update(Message::Recall(RecallStep::Newer));
    assert_eq!(panel.input.as_str(), "dra");

    // Typing in a recalled line leaves recall: Up starts again from the newest line.
    let _ = panel.update(Message::Recall(RecallStep::Older));
    let _ = panel.update(Message::Recall(RecallStep::Older));
    typed(&mut panel, "firs");
    let _ = panel.update(Message::Recall(RecallStep::Older));
    assert_eq!(panel.input.as_str(), "second");
    let _ = panel.update(Message::Recall(RecallStep::Newer));
    assert_eq!(panel.input.as_str(), "firs");
}

#[test]
fn a_send_ends_recall_and_the_new_line_is_the_newest() {
    let (mut panel, ..) = fake_tabs(1);
    send_line(&mut panel, "a");
    send_line(&mut panel, "b");
    let _ = panel.update(Message::Recall(RecallStep::Older));
    let _ = panel.update(Message::Recall(RecallStep::Older));
    assert_eq!(panel.input.as_str(), "a");

    assert!(panel.update(Message::Send).is_some());
    let _ = panel.update(Message::Recall(RecallStep::Older));

    assert_eq!(
        panel.input.as_str(),
        "a",
        "the resent line moved to the top"
    );
    let _ = panel.update(Message::Recall(RecallStep::Older));
    assert_eq!(panel.input.as_str(), "b");
}

#[test]
fn a_group_needs_a_name_and_a_saved_session() {
    let (mut panel, _tabs, _) = fake_tabs(2);
    let _ = panel.update(Message::SaveGroup);
    assert!(panel.groups.is_empty() && panel.notice.is_some());

    let _ = panel.update(Message::GroupNameChanged("x".to_owned()));
    let mut open = panel.open.clone();
    open.context.saved_sessions.clear();
    panel.set_open(open);
    let _ = panel.update(Message::SaveGroup);
    assert!(
        panel.groups.is_empty(),
        "quick connects cannot be saved in a group"
    );
}

/// Saves a group named `name` from the tabs at `members` and leaves it chosen.
fn saved_group(panel: &mut CommandPanel, tabs: &[TabId], members: &[usize], name: &str) {
    let _ = panel.update(Message::TargetChosen(TargetChoice::Selected));
    for tab in tabs {
        let _ = panel.update(Message::Selected(*tab, false));
    }
    for member in members {
        let _ = panel.update(Message::Selected(tabs[*member], true));
    }
    let _ = panel.update(Message::GroupNameChanged(name.to_owned()));
    let _ = panel.update(Message::SaveGroup);
}

fn rename(panel: &mut CommandPanel, name: &str) {
    let _ = panel.update(Message::GroupRenameChanged(name.to_owned()));
    let _ = panel.update(Message::RenameGroup);
}

#[test]
fn renaming_a_group_keeps_its_id_and_members_and_survives_a_restart() {
    let dir = tempfile::tempdir().expect("tempdir");
    let (config, data) = (dir.path().join("config"), dir.path().join("data"));
    let (mut panel, tabs, sessions) = fake_tabs(3);
    panel.open(&config, &data);
    saved_group(&mut panel, &tabs, &[0, 1], "core");
    saved_group(&mut panel, &tabs, &[2], "edge");
    let TargetChoice::Group(id, _) = panel.choice else {
        panic!("a group is chosen");
    };

    rename(&mut panel, "  Access  ");

    assert_eq!(
        panel.choice,
        TargetChoice::Group(id, "Access".to_owned()),
        "the chosen target follows the rename"
    );
    let names: Vec<_> = panel.groups.iter().map(|g| g.name.as_str()).collect();
    assert_eq!(names, ["Access", "core"], "the list stays in name order");
    assert_eq!(panel.group_rename, "Access");
    assert_eq!(panel.choices().len(), 4 + 2);

    let mut again = CommandPanel::new();
    again.open(&config, &data);
    let renamed = again.groups.iter().find(|g| g.id == id).expect("same id");
    assert_eq!(renamed.name, "Access");
    assert_eq!(renamed.session_ids, [sessions[2]]);
    assert_eq!(again.groups.len(), 2, "no copy was left under the old name");
}

#[test]
fn a_group_name_must_be_new_not_blank_and_at_most_64_characters() {
    let (mut panel, tabs, _) = fake_tabs(3);
    saved_group(&mut panel, &tabs, &[0], "core");
    saved_group(&mut panel, &tabs, &[1], "edge");
    let before = panel.groups.clone();

    for (name, wanted) in [
        (
            "   ".to_owned(),
            strings::COMMAND_GROUP_NEEDS_NAME.to_owned(),
        ),
        (
            "CORE".to_owned(),
            strings::COMMAND_GROUP_NAME_TAKEN.to_owned(),
        ),
        ("x".repeat(65), strings::command_group_name_too_long(64)),
    ] {
        rename(&mut panel, &name);
        assert_eq!(panel.groups, before, "{name:?} is refused");
        assert_eq!(panel.notice(), Some(wanted.as_str()));
    }

    rename(&mut panel, &"y".repeat(64));
    assert_eq!(panel.groups.len(), 2, "64 characters is allowed");

    rename(&mut panel, "edge");
    assert!(
        panel.groups.iter().any(|g| g.name == "edge"),
        "a group may keep its own name"
    );

    let _ = panel.update(Message::GroupNameChanged("Edge".to_owned()));
    let _ = panel.update(Message::SaveGroup);
    assert_eq!(panel.groups.len(), 2, "a new group cannot reuse a name");
}

#[test]
fn using_the_selected_tabs_replaces_the_members_and_reports_skipped_tabs() {
    let dir = tempfile::tempdir().expect("tempdir");
    let (config, data) = (dir.path().join("config"), dir.path().join("data"));
    let (mut panel, tabs, sessions) = fake_tabs(3);
    panel.open(&config, &data);
    saved_group(&mut panel, &tabs, &[0], "core");
    let TargetChoice::Group(id, _) = panel.choice else {
        panic!("a group is chosen");
    };
    // The third tab is a quick connect: it has no saved session.
    let mut open = panel.open.clone();
    open.context
        .saved_sessions
        .retain(|(tab, _)| *tab != tabs[2]);
    panel.set_open(open);
    for tab in &tabs[1..] {
        let _ = panel.update(Message::Selected(*tab, true));
    }
    let _ = panel.update(Message::Selected(tabs[0], false));

    let _ = panel.update(Message::UseSelectedAsMembers);

    assert_eq!(panel.groups[0].id, id, "the group keeps its id");
    assert_eq!(panel.groups[0].session_ids, [sessions[1]]);
    assert_eq!(panel.groups[0].name, "core");
    assert_eq!(
        panel.notice(),
        Some(strings::command_group_members(1, 1).as_str())
    );
    let mut again = CommandPanel::new();
    again.open(&config, &data);
    assert_eq!(again.groups[0].session_ids, [sessions[1]]);
}

#[test]
fn selected_tabs_without_saved_sessions_leave_the_members_alone() {
    let (mut panel, tabs, sessions) = fake_tabs(2);
    saved_group(&mut panel, &tabs, &[0], "core");
    let mut open = panel.open.clone();
    open.context.saved_sessions.clear();
    panel.set_open(open);
    let _ = panel.update(Message::Selected(tabs[0], false));

    let _ = panel.update(Message::UseSelectedAsMembers);
    assert_eq!(
        panel.groups[0].session_ids,
        [sessions[0]],
        "nothing selected"
    );

    let _ = panel.update(Message::Selected(tabs[1], true));
    let _ = panel.update(Message::UseSelectedAsMembers);
    assert_eq!(
        panel.groups[0].session_ids,
        [sessions[0]],
        "only quick connects"
    );
    assert_eq!(panel.notice(), Some(strings::COMMAND_GROUP_SELECT_FIRST));
}

#[test]
fn a_group_whose_members_are_all_closed_still_lists_and_can_be_managed() {
    let (mut panel, tabs, sessions) = fake_tabs(2);
    saved_group(&mut panel, &tabs, &[0, 1], "core");
    panel.set_open(OpenTabs::default());

    assert_eq!(panel.choices().len(), 4 + 1);
    assert!(panel.targets().is_empty());
    drop(panel.content());

    rename(&mut panel, "gone");
    assert_eq!(panel.groups[0].name, "gone");
    assert_eq!(panel.groups[0].session_ids, sessions);
}

#[test]
fn the_keyboard_reaches_the_group_controls_only_for_a_chosen_group() {
    let (mut panel, tabs, _) = fake_tabs(2);
    let pressed = |panel: &CommandPanel| -> Vec<Message> {
        Probe::new(panel.content())
            .activate_each(Named::Space)
            .into_iter()
            .flatten()
            .collect()
    };
    let manages = |messages: &[Message]| {
        ["RenameGroup", "UseSelectedAsMembers", "DeleteGroup"]
            .map(|name| messages.iter().filter(|m| format!("{m:?}") == name).count())
    };

    assert_eq!(manages(&pressed(&panel)), [0, 0, 0]);
    saved_group(&mut panel, &tabs, &[0], "core");
    assert_eq!(manages(&pressed(&panel)), [1, 1, 1]);
}

#[test]
fn typed_text_never_appears_in_debug_output() {
    let message = Message::InputChanged(Typed("hunter2".to_owned()));
    let (mut panel, ..) = fake_tabs(1);
    typed(&mut panel, "hunter2");
    let dispatch = panel.update(Message::Send).expect("sends");

    assert!(!format!("{message:?}").contains("hunter2"));
    assert!(!format!("{dispatch:?}").contains("hunter2"));
}

#[test]
fn the_panel_builds_a_view_in_every_state() {
    let (mut panel, tabs, _) = fake_tabs(3);
    drop(panel.content());
    panel.prefs.confirm_threshold = 1;
    typed(&mut panel, "x");
    let _ = panel.update(Message::Send);
    let _ = panel.update(Message::Excluded(tabs[0], true));
    panel.delivered(Delivery {
        sent: 1,
        failed: 1,
        skipped: 0,
        busy: 0,
    });
    let _ = panel.update(Message::RawToggled(true));
    drop(panel.content());
    drop(CommandPanel::new().content());
}

#[test]
fn focusing_the_panel_puts_keyboard_focus_in_the_command_input() {
    use crate::panels::focus_probe::{Probe, named};

    let (mut panel, ..) = fake_tabs(1);
    let gained = PanelHost::focus_changed(&mut panel, true);
    let lost = PanelHost::focus_changed(&mut panel, false);

    let mut probe = Probe::new(PanelHost::view(&panel));
    assert_eq!(probe.focused(), None, "nothing is focused before the hook");
    assert_eq!(probe.apply(lost), 0, "losing focus does not touch widgets");
    assert_eq!(probe.focused(), None);
    assert_eq!(probe.apply(gained), 1);
    assert_eq!(probe.focused(), Some(named("command-panel-input")));
}

#[test]
fn moving_focus_to_the_workspace_unfocuses_the_command_input() {
    use crate::panels::focus_probe::{focus_round_trip, named};

    let (panel, ..) = fake_tabs(1);
    let (held, after) = focus_round_trip(panel, Slot::Bottom);

    assert_eq!(held, Some(named("command-panel-input")));
    assert_eq!(after, None);
}

#[test]
fn the_window_losing_focus_unfocuses_the_command_input() {
    use crate::panels::focus_probe::{blur_round_trip, named};

    let (panel, ..) = fake_tabs(1);
    let (held, after) = blur_round_trip(panel, Slot::Bottom);

    assert_eq!(held, Some(named("command-panel-input")));
    assert_eq!(after, None);
}

/// The messages tapping Down on each control of `view` produces, flattened and printed.
fn down_taps(view: Element<'_, crate::app::Message>) -> Vec<String> {
    Probe::new(view)
        .activate_each(Named::ArrowDown)
        .into_iter()
        .flatten()
        .map(|message| format!("{message:?}"))
        .collect()
}

#[test]
fn the_quick_selector_is_the_drawers_target_selector_and_follows_it() {
    let mut panel = CommandPanel::new();
    // The target list is the first stop of both; the bar text box answers Down on its own.
    let quick = |panel: &CommandPanel| {
        let mut taps = down_taps(PanelHost::quick_actions(panel).expect("quick actions"));
        taps.truncate(1);
        taps
    };
    let drawer = |panel: &CommandPanel| {
        let mut taps = down_taps(PanelHost::view(panel));
        taps.truncate(1);
        taps
    };
    assert_eq!(quick(&panel), ["CommandPanel(TargetChosen(Window))"]);
    assert_eq!(quick(&panel), drawer(&panel));

    let message = Message::TargetChosen(TargetChoice::Window);
    let _ = panel.update(message);

    assert_eq!(quick(&panel), ["CommandPanel(TargetChosen(Tiles))"]);
    assert_eq!(quick(&panel), drawer(&panel));
}

#[test]
fn the_strip_shows_the_target_selector_while_the_send_tab_is_active() {
    use crate::panels::{Message as PanelMessage, Panels};

    let mut panels = Panels::<crate::app::Message>::default();
    panels
        .register(CommandPanel::new(), Slot::Bottom)
        .expect("bottom");
    let _ = panels.update(PanelMessage::TabActivated(CommandPanel::panel_id()));

    let mut slots = crate::layout::Slots::default();
    panels.fill_slots(&mut slots, crate::app::Message::Panels);
    let strip = slots.bottom.take().expect("a strip");
    let taps = down_taps(strip);

    assert!(
        taps.iter()
            .any(|tap| tap == "CommandPanel(TargetChosen(Window))"),
        "{taps:?}"
    );
}

/// One keyboard stop of a laid out view: its id, bounds and, for a text box, the text it
/// shows (the value, or the placeholder while empty).
struct Stop {
    id: Option<widget::Id>,
    bounds: iced::Rectangle,
    text: Option<String>,
}

/// Every keyboard stop of a view, in focus order, and the text a box reported just before its
/// stop (a text input reports its text first).
#[derive(Default)]
struct Stops(Vec<Stop>, Option<String>);

impl iced::advanced::widget::Operation for Stops {
    fn focusable(
        &mut self,
        id: Option<&widget::Id>,
        bounds: iced::Rectangle,
        _: &mut dyn iced::advanced::widget::operation::focusable::Focusable,
    ) {
        let text = self.1.take();
        self.0.push(Stop {
            id: id.cloned(),
            bounds,
            text,
        });
    }

    fn text_input(
        &mut self,
        _: Option<&widget::Id>,
        _: iced::Rectangle,
        state: &mut dyn iced::advanced::widget::operation::text_input::TextInput,
    ) {
        self.1 = Some(state.text().to_owned());
    }

    fn traverse(&mut self, operate: &mut dyn FnMut(&mut dyn iced::advanced::widget::Operation)) {
        operate(self);
    }
}

impl Stops {
    fn of<M>(view: Element<'_, M>, size: iced::Size) -> Self {
        let mut stops = Self::default();
        Probe::sized(view, size).operate(&mut stops);
        stops
    }

    fn with_id(&self, id: widget::Id) -> Option<&Stop> {
        self.0.iter().find(|stop| stop.id.as_ref() == Some(&id))
    }
}

/// A bottom panel that is not the send panel.
struct Other;

impl PanelHost<crate::app::Message> for Other {
    fn id(&self) -> PanelId {
        PanelId::new("other")
    }
    fn title(&self) -> &str {
        "other"
    }
    fn icon(&self) -> &str {
        "O"
    }
    fn slots(&self) -> &[Slot] {
        &[Slot::Bottom]
    }
    fn view(&self) -> Element<'_, crate::app::Message> {
        iced::widget::space::horizontal().into()
    }
}

const STRIP: iced::Size = iced::Size::new(900.0, 26.0);

/// Runs `check` on the bottom strip of `panel` registered next to `Other`, with the send tab
/// or the other one active and the drawer open or not.
fn with_strip<R>(
    panel: CommandPanel,
    send_active: bool,
    drawer: bool,
    check: impl FnOnce(Element<'_, crate::app::Message>) -> R,
) -> R {
    use crate::panels::{Message as PanelMessage, Panels};

    let mut panels = Panels::<crate::app::Message>::default();
    panels.register(Other, Slot::Bottom).expect("bottom");
    panels.register(panel, Slot::Bottom).expect("bottom");
    let active = if send_active {
        CommandPanel::panel_id()
    } else {
        PanelId::new("other")
    };
    let _ = panels.update(PanelMessage::TabActivated(active.clone()));
    if drawer {
        let _ = panels.update(PanelMessage::TabClicked(active));
    }
    let mut slots = crate::layout::Slots::default();
    panels.fill_slots(&mut slots, crate::app::Message::Panels);
    check(slots.bottom.take().expect("a strip"))
}

fn strip_stops(panel: CommandPanel, send_active: bool, drawer: bool) -> Stops {
    with_strip(panel, send_active, drawer, |strip| Stops::of(strip, STRIP))
}

#[test]
fn the_send_tab_puts_the_target_list_a_text_box_and_send_in_the_strip_open_or_closed() {
    let ids = |stops: &Stops| -> Vec<Option<widget::Id>> {
        stops.0.iter().map(|stop| stop.id.clone()).collect()
    };
    for drawer in [false, true] {
        let (panel, ..) = fake_tabs(1);
        let stops = strip_stops(panel, true, drawer);

        // Two tabs, the target list, the text box and Send.
        assert_eq!(stops.0.len(), 5, "drawer open: {drawer}");
        assert_eq!(ids(&stops)[3], Some(BAR_INPUT_ID), "drawer open: {drawer}");
        let field = stops.with_id(BAR_INPUT_ID).expect("the text box");
        assert!(
            stops.0[2].bounds.x < field.bounds.x,
            "the target list comes first"
        );
        assert!(
            stops.0[4].bounds.x >= field.bounds.x + field.bounds.width,
            "Send last"
        );
        assert!(
            field.bounds.height > SMALL_TEXT_SIZE && field.bounds.height <= 22.0,
            "{:?}",
            field.bounds
        );
        assert!(
            stops.0[1..]
                .iter()
                .all(|stop| stop.bounds.width <= field.bounds.width),
            "the text box is the widest control"
        );
    }

    let (panel, ..) = fake_tabs(1);
    assert_eq!(strip_stops(panel, false, false).0.len(), 2, "only the tabs");
}

#[test]
fn send_in_the_strip_follows_the_drawers_rule() {
    let pressed = |panel: CommandPanel| -> Vec<String> {
        with_strip(panel, true, false, |strip| {
            Probe::sized(strip, STRIP)
                .activate_each(Named::Space)
                .into_iter()
                .flatten()
                .map(|message| format!("{message:?}"))
                .collect()
        })
    };
    let sends = |taps: &[String]| taps.iter().any(|tap| tap == "CommandPanel(Send)");

    let (ready, ..) = fake_tabs(1);
    assert!(sends(&pressed(ready)));
    assert!(!sends(&pressed(CommandPanel::new())), "no targets");

    let (mut unreadable, ..) = fake_tabs(1);
    let _ = unreadable.update(Message::RawToggled(true));
    typed(&mut unreadable, "{key:");
    assert!(!sends(&pressed(unreadable)), "raw text that cannot be read");
}

#[test]
fn enter_and_the_arrow_keys_in_the_strip_text_box_send_and_recall() {
    let (panel, ..) = fake_tabs(1);
    let taps = with_strip(panel, true, false, |strip| {
        let mut probe = Probe::sized(strip, STRIP);
        assert_eq!(probe.apply(widget::operation::focus::<()>(BAR_INPUT_ID)), 1);
        [Named::Enter, Named::ArrowUp, Named::ArrowDown].map(|key| {
            probe
                .tap(key)
                .into_iter()
                .map(|message| format!("{message:?}"))
                .filter(|message| !message.contains("QuickFocused"))
                .collect::<Vec<_>>()
        })
    });

    assert_eq!(
        taps,
        [
            vec!["CommandPanel(Send)".to_owned()],
            vec!["CommandPanel(Recall(Older))".to_owned()],
            vec!["CommandPanel(Recall(Newer))".to_owned()],
        ]
    );
}

#[test]
fn the_strip_and_the_drawer_edit_one_text_with_two_ids() {
    let (mut panel, ..) = fake_tabs(1);
    typed(&mut panel, "uptime");
    let quick = Stops::of(PanelHost::quick_actions(&panel).expect("actions"), STRIP);
    let drawer = Stops::of(PanelHost::view(&panel), iced::Size::new(900.0, 700.0));

    let shown = |stops: &Stops, id| stops.with_id(id).and_then(|stop| stop.text.clone());
    assert_eq!(shown(&quick, BAR_INPUT_ID).as_deref(), Some("uptime"));
    assert!(
        drawer.with_id(INPUT_ID).is_some(),
        "the drawer box is the editor over the same text"
    );
    assert_eq!(panel.input.content().text(), "uptime");
    let ids: Vec<_> = quick
        .0
        .iter()
        .chain(&drawer.0)
        .filter_map(|s| s.id.clone())
        .collect();
    let distinct: HashSet<_> = ids.iter().collect();
    assert_eq!(distinct.len(), ids.len(), "no id is used twice: {ids:?}");
    assert_ne!(BAR_INPUT_ID, INPUT_ID);
}

#[test]
fn a_finished_send_shows_its_notice_in_the_empty_strip_text_box() {
    let (mut panel, ..) = fake_tabs(1);
    let shown = |panel: &CommandPanel| {
        let quick = Stops::of(PanelHost::quick_actions(panel).expect("actions"), STRIP);
        quick
            .with_id(BAR_INPUT_ID)
            .and_then(|stop| stop.text.clone())
    };
    assert_eq!(
        shown(&panel).as_deref(),
        Some(strings::COMMAND_INPUT_PLACEHOLDER)
    );

    panel.delivered(Delivery {
        sent: 2,
        failed: 1,
        skipped: 0,
        busy: 0,
    });

    assert_eq!(
        shown(&panel).as_deref(),
        panel.notice(),
        "the result stands where the line was"
    );
    assert_ne!(panel.notice(), Some(strings::COMMAND_INPUT_PLACEHOLDER));
}

#[test]
fn a_hidden_drawer_leaves_no_strip_and_so_no_text_box() {
    use crate::panels::{Message as PanelMessage, Panels, ViewItem};

    let mut panels = Panels::<crate::app::Message>::default();
    panels
        .register(CommandPanel::new(), Slot::Bottom)
        .expect("bottom");
    let _ = panels.update(PanelMessage::ToggleView(ViewItem::Drawer));

    let mut slots = crate::layout::Slots::default();
    panels.fill_slots(&mut slots, crate::app::Message::Panels);

    assert!(slots.bottom.is_none());
}

/// A panel with one tab and one sent line, so the history controls take part in the keyboard
/// order.
fn panel_with_history() -> CommandPanel {
    let (mut panel, ..) = fake_tabs(1);
    send_line(&mut panel, "uptime");
    panel
}

/// The options card's seven controls, in keyboard order, with the panel `width` wide.
fn options_stops(panel: &CommandPanel, width: f32) -> (Vec<Stop>, Vec<Stop>) {
    let mut stops = Stops::of(panel.content(), iced::Size::new(width, 700.0)).0;
    let options = stops.split_off(stops.len() - 7);
    (stops, options)
}

fn middle(stop: &Stop) -> f32 {
    stop.bounds.y + stop.bounds.height / 2.0
}

#[test]
fn the_options_card_sits_right_of_the_main_column_in_the_stated_order() {
    let (main, options) = options_stops(&panel_with_history(), 900.0);
    let [record, raw, history, clear, ending, name, save] = &options[..] else {
        panic!("seven options");
    };

    assert!(record.bounds.y < raw.bounds.y && raw.bounds.y < history.bounds.y);
    assert!((middle(history) - middle(clear)).abs() < 1.0, "one row");
    assert!(clear.bounds.x > history.bounds.x);
    assert!(clear.bounds.y < ending.bounds.y && ending.bounds.y < name.bounds.y);
    assert!((middle(name) - middle(save)).abs() < 1.0, "one line");
    assert!(save.bounds.x > name.bounds.x);

    let card_left = 900.0 - GAP - OPTIONS_WIDTH;
    for stop in &options {
        let right = stop.bounds.x + stop.bounds.width;
        assert!(
            stop.bounds.x >= card_left && right <= 900.0 - GAP,
            "{:?}",
            stop.bounds
        );
    }
    let left_edge = main
        .iter()
        .map(|stop| stop.bounds.x + stop.bounds.width)
        .fold(0.0, f32::max);
    assert!(
        left_edge < card_left,
        "the main column ends first: {left_edge}"
    );
}

#[test]
fn the_send_row_sits_right_of_the_target_select_and_the_text_box_has_a_full_width_row_below() {
    let (main, options) = options_stops(&panel_with_history(), 900.0);
    let [target, no_record, send, editor, ..] = &main[..] else {
        panic!("the main column starts with its controls");
    };

    let end = |stop: &Stop| stop.bounds.x + stop.bounds.width;
    assert!(
        no_record.bounds.x >= end(target) - 0.5,
        "check box right of the select"
    );
    assert!(
        send.bounds.x >= end(no_record) - 0.5,
        "Send right of the check box"
    );
    assert!((middle(target) - middle(no_record)).abs() < 1.0);
    assert!((middle(target) - middle(send)).abs() < 1.0);

    assert_eq!(editor.id, Some(INPUT_ID));
    let row_bottom = [target, no_record, send]
        .iter()
        .map(|stop| stop.bounds.y + stop.bounds.height)
        .fold(0.0, f32::max);
    assert!(editor.bounds.y >= row_bottom, "the text box is a row below");
    let column_width = 900.0 - 3.0 * GAP - OPTIONS_WIDTH;
    assert!((editor.bounds.x - GAP).abs() < 0.5, "{:?}", editor.bounds);
    assert!(
        (editor.bounds.width - column_width).abs() < 0.5,
        "the text box spans the main column: {:?}",
        editor.bounds
    );
    assert!(
        (options[0].bounds.x - (900.0 - GAP - OPTIONS_WIDTH + GAP)).abs() < 0.5,
        "the card is OPTIONS_WIDTH wide, its content one padding in: {:?}",
        options[0].bounds
    );
}

#[test]
fn the_options_move_below_the_main_column_just_under_the_two_column_width() {
    let below = |width: f32| {
        let (main, options) = options_stops(&panel_with_history(), width);
        let lowest = main.iter().map(|stop| stop.bounds.y).fold(0.0, f32::max);
        options[0].bounds.y > lowest
    };

    assert!(below(TWO_COLUMN_MIN - 1.0));
    assert!(!below(TWO_COLUMN_MIN));
}

#[test]
fn a_narrow_panel_puts_the_options_card_below_the_main_column() {
    let (main, options) = options_stops(&panel_with_history(), 300.0);
    let lowest = main.iter().map(|stop| stop.bounds.y).fold(0.0, f32::max);

    assert!(options[0].bounds.y > lowest, "below every main control");
    assert!(options[0].bounds.x < 300.0 / 2.0, "starting at the left");
}

#[test]
fn the_line_ending_choice_is_offered_only_outside_raw_mode() {
    let (mut panel, ..) = fake_tabs(1);
    let endings = |panel: &CommandPanel| {
        down_taps(PanelHost::view(panel))
            .iter()
            .filter(|tap| tap.contains("EndingChosen"))
            .count()
    };

    assert_eq!(endings(&panel), 1);
    let _ = panel.update(Message::RawToggled(true));
    assert_eq!(endings(&panel), 0);
}

#[test]
fn the_history_switch_carries_the_password_advice_as_its_tip() {
    assert!(strings::COMMAND_RECORD_HISTORY_TIP.contains(strings::COMMAND_RECORD_HISTORY));
    assert!(strings::COMMAND_RECORD_HISTORY_TIP.contains("password"));
}

/// A panel whose history holds `lines`, the first one sent first.
fn panel_remembering(lines: &[&str]) -> CommandPanel {
    let (mut panel, ..) = fake_tabs(1);
    for line in lines {
        send_line(&mut panel, line);
    }
    panel
}

fn search_history(panel: &mut CommandPanel, text: &str) {
    let _ = panel.update(Message::HistoryFilterChanged(Typed(text.to_owned())));
}

#[test]
fn the_history_search_lists_the_sent_lines_that_contain_what_was_typed() {
    let mut panel = panel_remembering(&["ls -la /var", "uptime", "LS"]);
    assert_eq!(panel.history_matches(), ["LS", "uptime", "ls -la /var"]);

    search_history(&mut panel, "-LA");
    assert_eq!(panel.history_matches(), ["ls -la /var"]);

    search_history(&mut panel, "zzz");
    assert!(panel.history_matches().is_empty());
}

#[test]
fn choosing_a_found_line_fills_the_text_box_restarts_recall_and_empties_the_search() {
    let mut panel = panel_remembering(&["ls -la /var", "uptime"]);
    let _ = panel.update(Message::Recall(RecallStep::Older));
    let _ = panel.update(Message::Recall(RecallStep::Older));
    search_history(&mut panel, "-la");

    let mut probe = Probe::new(panel.content());
    assert_eq!(probe.apply(widget::operation::focus::<()>(HISTORY_ID)), 1);
    let mut picked = probe.tap(Named::ArrowDown);
    picked.extend(probe.tap(Named::Enter));
    drop(probe);

    let [Message::HistoryChosen(Typed(line))] = &picked[..] else {
        panic!("one line was chosen: {picked:?}");
    };
    assert_eq!(line, "ls -la /var", "only the match was offered");
    for message in picked {
        let _ = panel.update(message);
    }
    assert_eq!(panel.input.as_str(), "ls -la /var");
    assert!(panel.history_filter.is_empty());
    let _ = panel.update(Message::Recall(RecallStep::Older));
    assert_eq!(
        panel.input.as_str(),
        "uptime",
        "Up starts again at the newest line"
    );
}

#[test]
fn clearing_the_history_clears_the_search_and_its_text_stays_out_of_debug_output() {
    let mut panel = panel_remembering(&["a"]);
    search_history(&mut panel, "secret");
    let message = Message::HistoryFilterChanged(Typed("secret".to_owned()));
    assert!(!format!("{message:?}").contains("secret"));

    let _ = panel.update(Message::ClearHistory);
    let _ = panel.update(Message::Confirm);

    assert!(panel.history_filter.is_empty());
    assert!(panel.prefs.history.entries().is_empty());
}

#[test]
fn the_history_search_is_the_third_stop_of_the_options_card() {
    let (_, options) = options_stops(&panel_remembering(&["a"]), 900.0);

    assert_eq!(options[2].id.as_ref(), Some(&HISTORY_ID));
    let blank = CommandPanel::new();
    let empty = Stops::of(blank.content(), iced::Size::new(900.0, 700.0));
    assert!(empty.with_id(HISTORY_ID).is_some(), "also with no history");
}

fn editor_key(key: Named, modifiers: keyboard::Modifiers) -> KeyPress {
    let key = keyboard::Key::Named(key);
    KeyPress {
        key: key.clone(),
        modified_key: key,
        physical_key: keyboard::key::Physical::Unidentified(
            keyboard::key::NativeCode::Unidentified,
        ),
        modifiers,
        text: None,
        status: text_editor::Status::Focused { is_hovered: false },
    }
}

/// The caret of a box holding `text` with the caret moved up `up` lines from its end.
fn caret_in(text: &str, up: usize) -> Caret {
    let mut send_text = SendText::default();
    send_text.set(text);
    for _ in 0..up {
        send_text.edit(text_editor::Action::Move(text_editor::Motion::Up));
    }
    Caret::of(&send_text)
}

#[test]
fn enter_sends_shift_enter_adds_a_line_and_the_arrows_recall_only_at_the_ends() {
    let none = keyboard::Modifiers::empty();
    let on_first = caret_in("a\nb", 1);
    let on_last = caret_in("a\nb", 0);

    assert!(matches!(
        on_last.binding(editor_key(Named::Enter, none)),
        Some(Binding::Custom(Message::Send))
    ));
    assert!(matches!(
        on_last.binding(editor_key(Named::Enter, keyboard::Modifiers::SHIFT)),
        Some(Binding::Enter)
    ));
    assert!(matches!(
        on_first.binding(editor_key(Named::ArrowUp, none)),
        Some(Binding::Custom(Message::Recall(RecallStep::Older)))
    ));
    assert!(
        matches!(
            on_last.binding(editor_key(Named::ArrowUp, none)),
            Some(Binding::Move(_))
        ),
        "Up on a later line moves the caret"
    );
    assert!(matches!(
        on_last.binding(editor_key(Named::ArrowDown, none)),
        Some(Binding::Custom(Message::Recall(RecallStep::Newer)))
    ));
    assert!(
        matches!(
            on_first.binding(editor_key(Named::ArrowDown, none)),
            Some(Binding::Move(_))
        ),
        "Down above the last line moves the caret"
    );
    assert!(
        matches!(
            on_first.binding(editor_key(Named::ArrowUp, keyboard::Modifiers::SHIFT)),
            Some(Binding::Select(_))
        ),
        "a chord is left to the editor"
    );
}

#[test]
fn a_selection_keeps_the_arrows_for_the_editor() {
    let mut send_text = SendText::default();
    send_text.set("one");
    send_text.edit(text_editor::Action::SelectAll);

    let selecting = Caret::of(&send_text);

    assert!(matches!(
        selecting.binding(editor_key(Named::ArrowUp, keyboard::Modifiers::empty())),
        Some(Binding::Move(_))
    ));
}

#[test]
fn edits_change_the_text_and_end_the_recall_walk_but_moving_the_caret_does_not() {
    let (mut panel, ..) = fake_tabs(1);
    send_line(&mut panel, "one");
    send_line(&mut panel, "two");
    let edit = |action| Message::Edit(EditAction(action));

    let _ = panel.update(Message::Recall(RecallStep::Older));
    let _ = panel.update(edit(text_editor::Action::Move(text_editor::Motion::Left)));
    let _ = panel.update(Message::Recall(RecallStep::Older));
    assert_eq!(panel.input.as_str(), "one", "a move keeps the walk going");

    let _ = panel.update(edit(text_editor::Action::Edit(text_editor::Edit::Insert(
        'x',
    ))));
    assert_eq!(panel.input.as_str(), "onex");
    let _ = panel.update(Message::Recall(RecallStep::Older));
    assert_eq!(
        panel.input.as_str(),
        "two",
        "typing restarted at the newest line"
    );
}

#[test]
fn a_text_of_three_lines_runs_three_commands_on_terminals_and_types_three_enters_on_desktops() {
    let (mut panel, tabs, _) = mixed_tabs();
    typed(&mut panel, "a\nb\nc");
    let sink = FakeSink::over(&panel);

    let delivery = panel.update(Message::Send).expect("sends").deliver(&sink);

    assert_eq!(delivery.sent, 3);
    assert_eq!(sink.bytes_of(tabs[0]), b"a\rb\rc\r");
    assert_eq!(
        sink.typed_to(tabs[1]),
        [
            Piece::Text("a".into()),
            Piece::Key(KeyToken::Enter),
            Piece::Text("b".into()),
            Piece::Key(KeyToken::Enter),
            Piece::Text("c".into()),
            Piece::Key(KeyToken::Enter),
        ]
    );
    assert!(panel.input.is_empty());
}

#[test]
fn edit_messages_never_show_the_typed_text_in_debug_output() {
    let paste = text_editor::Edit::Paste(std::sync::Arc::new("hunter2".to_owned()));
    let message = Message::Edit(EditAction(text_editor::Action::Edit(paste)));

    assert!(!format!("{message:?}").contains("hunter2"));
}

const DRAWER: iced::Size = iced::Size::new(900.0, 700.0);

/// The height of the text box `panel` draws in a drawer `height` high.
fn editor_height(panel: &CommandPanel, height: f32) -> f32 {
    let stops = Stops::of(panel.content(), iced::Size::new(900.0, height));
    stops.with_id(INPUT_ID).expect("the text box").bounds.height
}

#[test]
fn the_drawers_text_box_is_three_lines_high_by_default_and_the_focus_target() {
    let (mut panel, ..) = fake_tabs(1);
    panel.input.set("one\ntwo\nthree\nfour");
    let stops = Stops::of(panel.content(), DRAWER);

    let editor = stops.with_id(INPUT_ID).expect("the text box");

    assert!(
        (editor.bounds.height - EDITOR.for_lines(3.0)).abs() < 0.01,
        "{:?}",
        editor.bounds
    );
}

#[test]
fn a_saved_text_box_height_is_the_one_drawn() {
    let (mut panel, ..) = fake_tabs(1);
    panel.prefs.editor_height = Some(90.0);

    assert!((editor_height(&panel, 700.0) - 90.0).abs() < 0.01);

    panel.prefs.editor_height = Some(1.0e6);
    assert!(
        (editor_height(&panel, 2000.0) - EDITOR.max()).abs() < 0.01,
        "held to the most lines"
    );
}

/// The bounds of every text a view shows, in tree order.
struct TextBounds(Vec<(String, iced::Rectangle)>);

impl iced::advanced::widget::Operation for TextBounds {
    fn text(
        &mut self,
        _: Option<&iced::advanced::widget::Id>,
        bounds: iced::Rectangle,
        text: &str,
    ) {
        self.0.push((text.to_owned(), bounds));
    }

    fn traverse(&mut self, operate: &mut dyn FnMut(&mut dyn iced::advanced::widget::Operation)) {
        operate(self);
    }
}

/// The bounds of the title text of each session row ("tab" in `fake_tabs`), top to bottom.
fn row_titles(panel: &CommandPanel, size: iced::Size) -> Vec<iced::Rectangle> {
    let mut texts = TextBounds(Vec::new());
    Probe::sized(panel.content(), size).operate(&mut texts);
    texts
        .0
        .into_iter()
        .filter(|(text, _)| text == "tab")
        .map(|(_, bounds)| bounds)
        .collect()
}

/// Where the first session row starts: the title's top less the row's own centring.
fn first_row_top(panel: &CommandPanel, size: iced::Size) -> f32 {
    let title = row_titles(panel, size)[0];
    title.y - (TAB_ROW_HEIGHT - title.height) / 2.0
}

#[test]
fn the_row_heights_the_shrink_rule_adds_up_match_the_real_layout() {
    let (mut panel, tabs, _) = fake_tabs(6);
    let editor = EDITOR.for_lines(3.0);
    let plain_top = 2.0 * GAP + CONTROLS_HEIGHT + editor + 2.0 * GAP + resize_grip::GRIP_HEIGHT;

    let stops = Stops::of(panel.content(), DRAWER);
    let at = stops.with_id(INPUT_ID).expect("the text box").bounds.y;
    assert!(
        (at - (2.0 * GAP + CONTROLS_HEIGHT)).abs() < 0.5,
        "controls: {at}"
    );
    let titles = row_titles(&panel, DRAWER);
    let pitch = titles[1].y - titles[0].y;
    assert!(
        (pitch - (TAB_ROW_HEIGHT + TAB_ROW_GAP)).abs() < 0.5,
        "session rows: {pitch}"
    );
    let top = first_row_top(&panel, DRAWER);
    assert!((top - plain_top).abs() < 0.5, "{top} against {plain_top}");

    let _ = panel.update(Message::RawToggled(true));
    let raw = first_row_top(&panel, DRAWER) - top;
    let expected = CHIPS_HEIGHT + SMALL_LINE_HEIGHT + 2.0 * GAP;
    assert!(
        (raw - expected).abs() < 0.5,
        "chips and hint: {raw} against {expected}"
    );

    let _ = panel.update(Message::RawToggled(false));
    panel.notice = Some("sent".to_owned());
    let notice = first_row_top(&panel, DRAWER) - top;
    let expected = SMALL_LINE_HEIGHT + GAP;
    assert!(
        (notice - expected).abs() < 0.5,
        "notice: {notice} against {expected}"
    );

    panel.notice = None;
    let _ = panel.update(Message::TargetChosen(TargetChoice::Selected));
    let _ = panel.update(Message::Selected(tabs[0], true));
    let _ = panel.update(Message::GroupNameChanged("core".to_owned()));
    let _ = panel.update(Message::SaveGroup);
    assert!(panel.chosen_group().is_some());
    let manage = first_row_top(&panel, DRAWER) - top;
    let expected = MANAGE_HEIGHT + GAP;
    assert!(
        (manage - expected).abs() < 0.5,
        "group row: {manage} against {expected}"
    );
}

#[test]
fn a_short_drawer_shrinks_the_text_box_so_three_session_rows_stay_in_view() {
    let (mut panel, ..) = fake_tabs(6);
    panel.prefs.editor_height = Some(150.0);

    let heights = [140.0, 200.0, 400.0].map(|height| {
        let size = iced::Size::new(900.0, height);
        for title in &row_titles(&panel, size)[..KEPT_TAB_ROWS] {
            assert!(
                title.y + title.height <= height,
                "row {title:?} reaches past a drawer {height} high"
            );
        }
        editor_height(&panel, height)
    });

    assert!(
        heights[0] < heights[1] && heights[1] < heights[2],
        "{heights:?}"
    );
    assert!(
        (heights[2] - 150.0).abs() < 0.01,
        "with room it keeps the saved height"
    );
    assert!(heights[0] >= EDITOR.min() - 0.01);
    assert_eq!(
        panel.prefs.editor_height,
        Some(150.0),
        "the saved height stays"
    );
    assert!(
        (editor_height(&panel, 60.0) - EDITOR.min()).abs() < 0.01,
        "never below one line"
    );
}

/// The messages of pressing the grip under the text box, moving `distance` pixels down and
/// letting go.
fn grip_drag(panel: &CommandPanel, distance: f32) -> Vec<Message> {
    let stops = Stops::of(panel.content(), DRAWER);
    let editor = stops.with_id(INPUT_ID).expect("the text box").bounds;
    let at = iced::Point::new(100.0, editor.y + editor.height + GAP + 3.0);
    let to = iced::Point::new(at.x, at.y + distance);
    let moved = |position| iced::Event::Mouse(iced::mouse::Event::CursorMoved { position });
    let mut probe = Probe::sized(panel.content(), DRAWER);
    let mut messages = probe.send_at(&[moved(at)], at);
    messages.extend(probe.send_at(
        &[iced::Event::Mouse(iced::mouse::Event::ButtonPressed(
            iced::mouse::Button::Left,
        ))],
        at,
    ));
    messages.extend(probe.send_at(&[moved(to)], to));
    messages.extend(probe.send_at(
        &[iced::Event::Mouse(iced::mouse::Event::ButtonReleased(
            iced::mouse::Button::Left,
        ))],
        to,
    ));
    messages
}

#[test]
fn dragging_the_grip_resizes_the_text_box_and_saves_the_height() {
    let dir = tempfile::tempdir().expect("tempdir");
    let (config, data) = (dir.path().join("config"), dir.path().join("data"));
    let (mut panel, ..) = fake_tabs(3);
    panel.open(&config, &data);
    let start = editor_height(&panel, 700.0);

    for message in grip_drag(&panel, 30.0) {
        let _ = panel.update(message);
    }

    assert!((editor_height(&panel, 700.0) - (start + 30.0)).abs() < 0.01);
    let saved = SingletonStore::<BroadcastPrefs>::open(&config, PREFS_FILE, BACKUPS)
        .expect("open")
        .load()
        .expect("the height was written")
        .into_value();
    let height = saved.editor_height.expect("the height was saved");
    assert!((height - (start + 30.0)).abs() < 0.01, "{height}");
    let mut again = CommandPanel::new();
    again.open(&config, &data);
    assert!((editor_height(&again, 700.0) - (start + 30.0)).abs() < 0.01);

    for message in grip_drag(&panel, -1000.0) {
        let _ = panel.update(message);
    }
    assert!(
        (editor_height(&panel, 700.0) - EDITOR.min()).abs() < 0.01,
        "a drag past the top leaves one line"
    );
}

#[test]
fn a_grip_drag_is_not_saved_until_it_ends() {
    let dir = tempfile::tempdir().expect("tempdir");
    let (config, data) = (dir.path().join("config"), dir.path().join("data"));
    let (mut panel, ..) = fake_tabs(3);
    panel.open(&config, &data);
    let messages = grip_drag(&panel, 30.0);
    let (ended, moving) = messages.split_last().expect("messages");
    assert!(matches!(ended, Message::EditorResized), "{ended:?}");

    for message in moving {
        let _ = panel.update(message.clone());
    }

    let on_disk = SingletonStore::<BroadcastPrefs>::open(&config, PREFS_FILE, BACKUPS)
        .expect("open")
        .load();
    assert_eq!(
        on_disk
            .ok()
            .and_then(|loaded| loaded.into_value().editor_height),
        None
    );
    assert!(panel.prefs.editor_height.is_some(), "shown while dragging");
}

#[test]
fn the_input_focus_task_reaches_the_drawers_text_box() {
    let (panel, ..) = fake_tabs(1);
    let mut probe = Probe::sized(panel.content(), iced::Size::new(900.0, 700.0));

    assert_eq!(probe.apply(CommandPanel::input_focus()), 1);
}

fn char_key(text: &str) -> iced::Event {
    let key = keyboard::Key::Character(text.into());
    iced::Event::Keyboard(keyboard::Event::KeyPressed {
        key: key.clone(),
        modified_key: key,
        physical_key: keyboard::key::Physical::Unidentified(
            keyboard::key::NativeCode::Unidentified,
        ),
        location: keyboard::Location::Standard,
        modifiers: keyboard::Modifiers::empty(),
        text: Some(text.into()),
        repeat: false,
    })
}

#[test]
fn the_strip_box_edits_one_line_and_for_more_shows_the_first_line_and_the_count_read_only() {
    let (mut panel, ..) = fake_tabs(1);
    let typed_in_the_strip = |panel: &CommandPanel| -> (Option<String>, Vec<String>) {
        let size = iced::Size::new(900.0, 26.0);
        let shown = Stops::of(PanelHost::quick_actions(panel).expect("actions"), size);
        let text = shown
            .with_id(BAR_INPUT_ID)
            .and_then(|stop| stop.text.clone());
        let mut probe = Probe::sized(PanelHost::quick_actions(panel).expect("actions"), size);
        assert_eq!(probe.apply(widget::operation::focus::<()>(BAR_INPUT_ID)), 1);
        let sent = probe
            .send(&[char_key("x")])
            .into_iter()
            .map(|message| format!("{message:?}"))
            .collect();
        (text, sent)
    };

    typed(&mut panel, "one line");
    let (text, sent) = typed_in_the_strip(&panel);
    assert_eq!(text.as_deref(), Some("one line"));
    assert_eq!(sent, ["CommandPanel(InputChanged(<redacted>))"]);

    typed(&mut panel, "first\nsecond");
    let (text, sent) = typed_in_the_strip(&panel);
    assert_eq!(text.as_deref(), Some("first (+1 more line)"));
    assert!(sent.is_empty(), "read only: {sent:?}");

    typed(&mut panel, "a\nb\nc");
    let (text, _) = typed_in_the_strip(&panel);
    assert_eq!(text.as_deref(), Some("a (+2 more lines)"));
    assert!(
        panel.update(Message::Send).is_some(),
        "Send still sends everything"
    );
}

#[test]
fn a_multi_line_history_entry_is_listed_on_one_line_and_chosen_with_its_newlines() {
    let mut panel = fake_tabs(1).0;
    typed(&mut panel, "echo a\necho b");
    assert!(panel.update(Message::Send).is_some());
    search_history(&mut panel, "echo b");
    assert_eq!(panel.history_matches(), ["echo a\necho b"]);
    let listed = HistoryLine("echo a\necho b".to_owned()).to_string();
    assert_eq!(
        listed,
        format!("echo a{}echo b", strings::COMMAND_NEWLINE_MARK)
    );

    let mut probe = Probe::new(panel.content());
    assert_eq!(probe.apply(widget::operation::focus::<()>(HISTORY_ID)), 1);
    let mut picked = probe.tap(Named::ArrowDown);
    picked.extend(probe.tap(Named::Enter));
    drop(probe);
    for message in picked {
        let _ = panel.update(message);
    }

    assert_eq!(panel.input.as_str(), "echo a\necho b");
    assert_eq!(panel.input.line_count(), 2);
}
