use iced::keyboard::key::{self, Named};
use iced::keyboard::{Location, Modifiers};
use iced::widget::pane_grid::Direction;
use transitus_term::security_gate::EscapePolicy;

use super::tabs::DropZone;
use super::*;

fn policy() -> SharedEscapePolicy {
    SharedEscapePolicy::new(EscapePolicy::default())
}

/// A workspace with no tabs and no pending events, whatever the environment asks for.
fn empty() -> Workspace {
    let mut workspace = Workspace::new(policy());
    workspace.close_all();
    workspace.take_events();
    workspace
}

fn placeholder() -> Content {
    Content::Placeholder { kind: "x".into() }
}

#[test]
fn a_saved_files_tab_restores_as_a_placeholder_with_its_kind_and_key() {
    let saved = SavedTab {
        title: "files".into(),
        kind: content::KIND_FILES.into(),
        session: Some("quick:sftp:h:22".into()),
        split_monitors: Vec::new(),
    };
    let tab = restored_tab(&LiveTracker::default(), &policy(), &saved, 1);
    assert!(matches!(tab.content(), Content::Placeholder { kind } if kind == content::KIND_FILES));
    assert_eq!(tab.kind(), content::KIND_FILES, "saved again as it was");
    assert_eq!(tab.session(), Some("quick:sftp:h:22"));
}

fn open(workspace: &mut Workspace, title: &str) -> TabId {
    workspace.open_content(title, None, placeholder())
}

fn titles(workspace: &Workspace) -> Vec<Vec<String>> {
    workspace
        .tiling
        .tiles()
        .map(|(_, tile)| tile.tabs().iter().map(|t| t.title().to_owned()).collect())
        .collect()
}

fn send(workspace: &mut Workspace, message: Message) {
    let _ = workspace.update(message);
}

fn closed(events: &[Event]) -> usize {
    events
        .iter()
        .filter(|event| matches!(event, Event::TabClosed { .. }))
        .count()
}

fn tab_of(workspace: &Workspace, id: TabId) -> &Tab {
    workspace.tabs().find(|tab| tab.id() == id).expect("a tab")
}

#[test]
fn a_host_title_is_set_cleaned_and_cleared_on_its_tab() {
    let mut workspace = empty();
    let tab = open(&mut workspace, "router");

    workspace.set_tab_host_title(tab, Some("\x1b]0;\x07user@host".to_owned()));
    assert_eq!(tab_of(&workspace, tab).host_title(), Some("]0;user@host"));
    assert_eq!(tab_of(&workspace, tab).title(), "router");

    workspace.set_tab_host_title(tab, Some("z".repeat(500)));
    let shown = tab_of(&workspace, tab).host_title().map(str::len);
    assert_eq!(shown, Some(content::MAX_HOST_TITLE_CHARS));

    workspace.set_tab_host_title(tab, None);
    assert_eq!(tab_of(&workspace, tab).host_title(), None);
    workspace.set_tab_host_title(TabId::test(u64::MAX), Some("none".to_owned()));
}

fn host_rule(session: &str) -> TitleRule {
    use transitus_core::tab_title::{TabTitle, TabTitleMode, TitleContext};

    let host = TabTitle {
        mode: TabTitleMode::Host,
        template: String::new(),
    };
    let context = TitleContext {
        session: session.to_owned(),
        ..TitleContext::default()
    };
    TitleRule::new(&host, &TabTitle::default(), context)
}

#[test]
fn a_title_rule_changes_the_label_and_never_the_title_or_the_saved_layout() {
    let mut workspace = empty();
    let tab = open(&mut workspace, "router");
    workspace.set_tab_title_rule(tab, host_rule("router"));
    workspace.set_tab_host_title(tab, Some("admin@router:~".to_owned()));

    assert_eq!(tab_of(&workspace, tab).label_parts().main, "admin@router:~");
    assert_eq!(tab_of(&workspace, tab).title(), "router");
    let saved = format!("{:?}", SavedLayout::capture(&workspace.tiling));
    assert!(saved.contains("router"), "{saved}");
    assert!(!saved.contains("admin@router"), "{saved}");

    workspace.set_tab_title_rule(TabId::test(u64::MAX), host_rule("none"));
    assert_eq!(workspace.tabs().count(), 1, "a missing tab is a no-op");
}

/// Sends `event` with the pointer at every spot of a sweep over the top of the window, where
/// the tab bar is, and returns the first published message `wanted` accepts.
fn pointer_on_bar(
    workspace: &Workspace,
    event: iced::Event,
    wanted: impl Fn(&Message) -> bool,
) -> Option<Message> {
    use crate::dialogs::keys::harness::Ui;

    let mut ui = Ui::new(workspace.view(TerminalTheme::default()));
    for y in (0..44).step_by(3) {
        for x in (0..900).step_by(8) {
            let at = Point::new(x as f32, y as f32);
            if let Some(found) = ui
                .send(std::slice::from_ref(&event), Some(at))
                .into_iter()
                .find(&wanted)
            {
                return Some(found);
            }
        }
    }
    None
}

fn button_press(button: mouse::Button) -> iced::Event {
    iced::Event::Mouse(mouse::Event::ButtonPressed(button))
}

#[test]
fn a_right_press_on_any_tab_opens_its_menu_and_starts_no_drag() {
    let mut workspace = empty();
    let (first, second) = (open(&mut workspace, "a"), open(&mut workspace, "b"));
    assert_eq!(workspace_active(&workspace), Some(second));

    let press = pointer_on_bar(
        &workspace,
        button_press(mouse::Button::Right),
        |m| matches!(m, Message::TabMenu(tab, _) if *tab == first),
    )
    .expect("a right press on the first tab asks for its menu");
    send(&mut workspace, press);

    assert_eq!(workspace.open_tab_menu(), Some(first));
    assert!(workspace.drag.is_none(), "a right press is not a drag");
    assert_eq!(workspace_active(&workspace), Some(second), "no tab switch");
}

fn workspace_active(workspace: &Workspace) -> Option<TabId> {
    workspace.active_tab().map(Tab::id)
}

#[test]
fn a_left_press_still_starts_a_drag_and_a_middle_press_still_closes() {
    let mut workspace = empty();
    let (first, _second) = (open(&mut workspace, "a"), open(&mut workspace, "b"));

    let left = pointer_on_bar(
        &workspace,
        button_press(mouse::Button::Left),
        |m| matches!(m, Message::TabPressed(_, tab) if *tab == first),
    )
    .expect("a left press on the first tab");
    send(&mut workspace, left);
    assert!(workspace.drag.is_some());
    assert_eq!(workspace.open_tab_menu(), None, "no menu from a left press");

    let middle = pointer_on_bar(
        &workspace,
        button_press(mouse::Button::Middle),
        |m| matches!(m, Message::CloseTab(tab) if *tab == first),
    )
    .expect("a middle press on the first tab");
    send(&mut workspace, middle);
    assert!(!workspace.contains_tab(first));
}

#[test]
fn a_menu_choice_is_reported_to_the_host_except_close_which_closes_the_tab() {
    let mut workspace = empty();
    let (first, second) = (open(&mut workspace, "a"), open(&mut workspace, "b"));

    send(
        &mut workspace,
        Message::TabAction(first, TabAction::Disconnect),
    );
    assert_eq!(
        workspace.take_events(),
        [Event::TabAction {
            tab: first,
            action: TabAction::Disconnect
        }]
    );

    send(&mut workspace, Message::TabAction(first, TabAction::Close));
    let events = workspace.take_events();
    assert_eq!(closed(&events), 1, "{events:?}");
    assert!(
        !events
            .iter()
            .any(|event| matches!(event, Event::TabAction { .. })),
        "Close is the workspace's own"
    );
    assert!(!workspace.contains_tab(first));
    assert!(workspace.contains_tab(second));
}

/// Whether the open menu of `tab` offers Close tabs to the right, to the left and Close
/// other tabs, after the host answered with a state that allows nothing else.
fn bulk_closes_offered(workspace: &mut Workspace, tab: TabId) -> [bool; 3] {
    use crate::widgets::annotated::probe::collect;
    use crate::widgets::context_menu::{MenuNode, context_menu};

    send(workspace, Message::TabMenu(tab, Point::ORIGIN));
    workspace.set_open_tab_menu(TabMenuState::default());
    let view = context_menu(
        iced::widget::text("tab"),
        workspace.tab_menu.entries(tab),
        workspace.tab_menu.state_for(tab),
    );
    let enabled: Vec<bool> = collect::<MenuNode, Message>(view.into())
        .into_iter()
        .filter_map(|node| match node {
            MenuNode::Item { enabled, .. } => Some(enabled),
            MenuNode::Menu { .. } => None,
        })
        .collect();
    send(workspace, Message::TabMenuClose);
    enabled[enabled.len() - 3..]
        .try_into()
        .expect("three items")
}

#[test]
fn open_settings_is_offered_only_when_a_user_setting_refused_the_connection() {
    use transitus_proto::restriction::{RestrictedSetting, Restriction};

    use crate::widgets::failure_panel::{FailureReason, FailureReport, OPEN_SETTINGS_ID};

    fn view(workspace: &Workspace) -> Element<'_, Message> {
        workspace.view(TerminalTheme::default())
    }
    let mut workspace = empty();
    let _tab = open(&mut workspace, "a");
    let failed = |restriction: Option<Restriction>| {
        let report = FailureReport::new(FailureReason::ConnectFailed, "no common algorithm");
        let report = match restriction {
            Some(restriction) => report.with_restriction(restriction),
            None => report,
        };
        move |_: TabId| Some(SessionOverlay::Failed(report.clone()))
    };
    let shows_button = |workspace: &Workspace| {
        crate::credential_origin::probe::texts(view(workspace))
            .contains(&strings::FAILURE_OPEN_SETTINGS.to_owned())
    };

    let legacy = RestrictedSetting::LegacyHostKeys;
    workspace.set_tab_overlays(failed(Some(Restriction::user(legacy))));
    assert!(shows_button(&workspace));
    let pressed = {
        let mut ui = Ui::new(view(&workspace));
        ui.focus(OPEN_SETTINGS_ID);
        ui.tap(Named::Enter)
    };
    for message in pressed {
        send(&mut workspace, message);
    }
    assert_eq!(
        workspace.take_events(),
        [Event::OpenSettings(RowId::HostKeyLegacy)]
    );

    workspace.set_tab_overlays(failed(Some(Restriction::admin(legacy))));
    assert!(!shows_button(&workspace), "the administrator's value");
    workspace.set_tab_overlays(failed(None));
    assert!(!shows_button(&workspace), "no setting behind it");
}

#[test]
fn a_tab_shows_its_session_overlay_and_the_failure_panel_reaches_the_host() {
    use crate::widgets::connecting::{ConnectClock, probe as connecting};
    use crate::widgets::failure_panel::{
        FailureReason, FailureReport, RETRY_ID, SHOW_DETAIL_ID, probe as failures,
    };

    fn view(workspace: &Workspace) -> Element<'_, Message> {
        workspace.view(TerminalTheme::default())
    }
    let mut workspace = empty();
    let tab = open(&mut workspace, "a");
    assert!(connecting::connecting(view(&workspace)).is_empty());

    let clock = ConnectClock::start(std::time::Instant::now(), Some(Duration::from_secs(20)));
    workspace.set_tab_overlays(|_| {
        Some(SessionOverlay::Connecting {
            clock: Some(clock.clone()),
            reconnecting: false,
        })
    });
    let shown = connecting::connecting(view(&workspace));
    assert_eq!(shown.len(), 1);
    assert_eq!(shown[0].heading, strings::CONNECT_CONNECTING);
    assert!(
        shown[0]
            .elapsed
            .as_deref()
            .is_some_and(|label| label.ends_with(" / 20s"))
    );

    let report = FailureReport::new(FailureReason::ConnectFailed, "refused")
        .with_short("The server refused the connection");
    workspace.set_tab_overlays(|_| Some(SessionOverlay::Failed(report.clone())));
    assert!(connecting::connecting(view(&workspace)).is_empty());
    assert_eq!(
        failures::reports(view(&workspace)),
        std::slice::from_ref(&report)
    );
    let shown = crate::credential_origin::probe::texts(view(&workspace));
    assert!(
        shown.contains(&"The server refused the connection".to_owned()),
        "{shown:?}"
    );
    assert!(!shown.contains(&"refused".to_owned()), "{shown:?}");

    let mut pressed = Vec::new();
    {
        let mut ui = Ui::new(view(&workspace));
        for id in [RETRY_ID, SHOW_DETAIL_ID] {
            ui.focus(id);
            pressed.extend(ui.tap(Named::Enter));
        }
    }
    for message in pressed {
        send(&mut workspace, message);
    }
    assert_eq!(
        workspace.take_events(),
        [
            Event::TabAction {
                tab,
                action: TabAction::Reconnect
            },
            Event::FailureDetail { tab, report }
        ]
    );

    workspace.set_tab_overlays(|_| None);
    assert!(failures::reports(view(&workspace)).is_empty());
}

#[test]
fn the_bulk_closes_are_offered_only_where_the_tile_has_a_tab_for_them() {
    let mut workspace = empty();
    let only = open(&mut workspace, "only");
    assert_eq!(
        bulk_closes_offered(&mut workspace, only),
        [false, false, false],
        "the only tab"
    );

    let (second, third) = (open(&mut workspace, "b"), open(&mut workspace, "c"));

    assert_eq!(
        bulk_closes_offered(&mut workspace, only),
        [true, false, true],
        "the first tab"
    );
    assert_eq!(
        bulk_closes_offered(&mut workspace, second),
        [true, true, true],
        "a middle tab"
    );
    assert_eq!(
        bulk_closes_offered(&mut workspace, third),
        [false, true, true],
        "the last tab"
    );
}

#[test]
fn a_bulk_close_closes_the_tabs_of_its_tile_on_that_side_and_reports_each_once() {
    let cases = [
        (TabAction::CloseRight, vec!["a", "b"]),
        (TabAction::CloseLeft, vec!["b", "c", "d"]),
        (TabAction::CloseOthers, vec!["b"]),
    ];
    for (action, remaining) in cases {
        let mut workspace = empty();
        let tabs: Vec<TabId> = ["a", "b", "c", "d"]
            .into_iter()
            .map(|title| open(&mut workspace, title))
            .collect();
        let pane = workspace.focused_pane();
        send(&mut workspace, Message::Split(pane, Axis::Vertical));
        let elsewhere = open(&mut workspace, "elsewhere");
        workspace.take_events();

        send(&mut workspace, Message::TabAction(tabs[1], action));

        assert_eq!(
            titles(&workspace),
            [
                remaining
                    .iter()
                    .map(|t| (*t).to_owned())
                    .collect::<Vec<_>>(),
                vec!["elsewhere".to_owned()]
            ],
            "{action:?}"
        );
        let events = workspace.take_events();
        let mut closed_ids: Vec<TabId> = events
            .iter()
            .filter_map(|event| match event {
                Event::TabClosed { tab, .. } => Some(*tab),
                _ => None,
            })
            .collect();
        closed_ids.sort();
        let mut gone: Vec<TabId> = tabs
            .iter()
            .copied()
            .filter(|tab| !workspace.contains_tab(*tab))
            .collect();
        gone.sort();
        assert_eq!(closed_ids, gone, "{action:?}: one TabClosed per closed tab");
        assert!(
            !events
                .iter()
                .any(|event| matches!(event, Event::TabAction { .. })),
            "{action:?} is the workspace's own"
        );
        assert!(workspace.contains_tab(elsewhere));
    }
}

#[test]
fn a_bulk_close_on_a_tab_with_nothing_to_close_does_nothing() {
    let mut workspace = empty();
    let (first, _second) = (open(&mut workspace, "a"), open(&mut workspace, "b"));
    workspace.take_events();

    send(
        &mut workspace,
        Message::TabAction(first, TabAction::CloseLeft),
    );

    assert_eq!(workspace.tabs().count(), 2);
    assert!(workspace.take_events().is_empty());
}

/// Three tabs in one tile, the last (active) one held by a script's run.
fn three_with_the_last_held() -> (Workspace, Vec<TabId>) {
    let mut workspace = empty();
    let tabs: Vec<TabId> = ["a", "b", "c"]
        .into_iter()
        .map(|title| open(&mut workspace, title))
        .collect();
    let last = tabs[2];
    workspace.set_tab_holds(|id| (id == last).then(|| script_hold(Duration::ZERO)));
    workspace.take_events();
    (workspace, tabs)
}

#[test]
fn every_user_close_of_a_held_tab_closes_nothing_and_asks_once() {
    type Case = (
        &'static str,
        fn(&[TabId], Pane) -> Message,
        fn(&[TabId], Pane) -> CloseRequest,
    );
    let cases: [Case; 7] = [
        (
            "tab button",
            |tabs, _| Message::CloseTab(tabs[2]),
            |tabs, _| CloseRequest::Tab(tabs[2]),
        ),
        (
            "menu Close",
            |tabs, _| Message::TabAction(tabs[2], TabAction::Close),
            |tabs, _| CloseRequest::Tab(tabs[2]),
        ),
        (
            "Ctrl+W",
            |_, _| Message::Action(Action::CloseTab),
            |tabs, _| CloseRequest::Tab(tabs[2]),
        ),
        (
            "Close right",
            |tabs, _| Message::TabAction(tabs[1], TabAction::CloseRight),
            |tabs, _| CloseRequest::Tabs(vec![tabs[2]]),
        ),
        (
            "Close others",
            |tabs, _| Message::TabAction(tabs[0], TabAction::CloseOthers),
            |tabs, _| CloseRequest::Tabs(vec![tabs[1], tabs[2]]),
        ),
        (
            "Close tile",
            |_, pane| Message::CloseTile(pane),
            |_, pane| CloseRequest::Tile(pane),
        ),
        (
            "Close all",
            |_, _| Message::CloseAll,
            |_, _| CloseRequest::All,
        ),
    ];
    for (name, message, request) in cases {
        let (mut workspace, tabs) = three_with_the_last_held();
        let pane = workspace.focused_pane();

        send(&mut workspace, message(&tabs, pane));

        assert_eq!(workspace.tabs().count(), 3, "{name}: nothing closed");
        let asked = request(&tabs, pane);
        assert_eq!(
            workspace.take_events(),
            [Event::CloseConfirmRequested {
                request: asked.clone(),
                held: vec![(tabs[2], "deploy.lua".to_owned())],
                live: 0,
            }],
            "{name}: one question and no TabClosed"
        );

        workspace.perform_close(asked);
        assert!(!workspace.contains_tab(tabs[2]), "{name}: answered");
        assert!(closed(&workspace.take_events()) >= 1);
    }
}

#[test]
fn a_close_that_misses_the_held_tab_goes_ahead_and_a_released_tab_closes_as_before() {
    let (mut workspace, tabs) = three_with_the_last_held();

    send(
        &mut workspace,
        Message::TabAction(tabs[2], TabAction::CloseLeft),
    );
    assert_eq!(titles(&workspace), [vec!["c".to_owned()]]);
    assert_eq!(closed(&workspace.take_events()), 2);

    workspace.set_tab_holds(|_| None);
    send(&mut workspace, Message::CloseTab(tabs[2]));
    assert_eq!(workspace.tabs().count(), 0);
    assert_eq!(closed(&workspace.take_events()), 1);
}

#[test]
fn a_question_names_every_held_tab_and_the_programmatic_closes_never_ask() {
    let mut workspace = empty();
    let tabs: Vec<TabId> = ["a", "b", "c"]
        .into_iter()
        .map(|title| open(&mut workspace, title))
        .collect();
    workspace.set_tab_holds(|id| (id != tabs[1]).then(|| script_hold(Duration::ZERO)));
    workspace.take_events();

    send(&mut workspace, Message::CloseAll);
    let events = workspace.take_events();
    assert_eq!(
        events,
        [Event::CloseConfirmRequested {
            request: CloseRequest::All,
            held: vec![
                (tabs[0], "deploy.lua".to_owned()),
                (tabs[2], "deploy.lua".to_owned())
            ],
            live: 0,
        }]
    );

    let detached = workspace.detach_tab(tabs[0]).expect("detaches");
    assert_eq!(detached.id(), tabs[0]);
    assert!(
        workspace.take_events().is_empty(),
        "moving a tab asks nothing"
    );

    assert!(workspace.close_tab(tabs[1]));
    workspace.close_all();
    assert_eq!(closed(&workspace.take_events()), 2);

    let (mut again, _) = three_with_the_last_held();
    again.shut_down();
    assert_eq!(closed(&again.take_events()), 3);
}

#[test]
fn a_menu_of_a_tab_that_closes_goes_away_and_a_stale_request_opens_nothing() {
    let mut workspace = empty();
    let first = open(&mut workspace, "a");
    send(&mut workspace, Message::TabMenu(first, Point::ORIGIN));
    assert_eq!(workspace.open_tab_menu(), Some(first));

    workspace.close_tab(first);
    assert_eq!(workspace.open_tab_menu(), None);

    send(&mut workspace, Message::TabMenu(first, Point::ORIGIN));
    send(&mut workspace, Message::TabMenuKey(first));
    assert_eq!(workspace.open_tab_menu(), None);
}

fn shown_messages(messages: &[Message]) -> Vec<String> {
    messages.iter().map(|m| format!("{m:?}")).collect()
}

#[test]
fn the_menu_key_and_shift_f10_open_the_menu_of_the_focused_tab_and_escape_closes_it() {
    use crate::dialogs::keys::harness::{Ui, press};

    let mut workspace = empty();
    let first = open(&mut workspace, "a");
    let _second = open(&mut workspace, "b");
    let key = TabMenu::key_id(first);

    let mut ui = Ui::new(workspace.view(TerminalTheme::default()));
    assert!(
        ui.send(&[press(Named::ContextMenu, false)], None)
            .is_empty(),
        "no tab has focus yet"
    );
    ui.focus(key.clone());
    for event in [
        press(Named::ContextMenu, false),
        test_support::key_press(Key::Named(Named::F10), Modifiers::SHIFT, None),
    ] {
        let opened = ui.send(&[event], None);
        assert_eq!(
            shown_messages(&opened),
            [format!("{:?}", Message::TabMenuKey(first))]
        );
    }
    drop(ui);

    send(&mut workspace, Message::TabMenuKey(first));
    assert_eq!(workspace.open_tab_menu(), Some(first));
    let mut ui = Ui::new(workspace.view(TerminalTheme::default()));
    let closed = ui.send(&[press(Named::Escape, false)], None);
    assert_eq!(
        shown_messages(&closed),
        [format!("{:?}", Message::TabMenuClose)]
    );
}

#[test]
fn only_an_enabled_item_can_be_chosen_from_the_keyboard() {
    use crate::dialogs::keys::harness::{Ui, press};

    let mut workspace = empty();
    let first = open(&mut workspace, "a");
    send(&mut workspace, Message::TabMenuKey(first));
    // The host allows nothing but Close, as for a tab with no session.
    workspace.set_open_tab_menu(TabMenuState::default());

    let mut ui = Ui::new(workspace.view(TerminalTheme::default()));
    let mut published = Vec::new();
    for named in [Named::ArrowDown, Named::ArrowUp, Named::Home, Named::End] {
        published.extend(ui.send(&[press(named, false)], None));
    }
    assert!(
        published.is_empty(),
        "moving the highlight publishes nothing"
    );
    published.extend(ui.send(&[press(Named::Enter, false)], None));

    assert_eq!(
        shown_messages(&published),
        [
            format!("{:?}", Message::TabAction(first, TabAction::Close)),
            format!("{:?}", Message::TabMenuClose),
        ]
    );
}

#[test]
fn a_menu_choice_in_flight_under_a_modal_is_dropped_for_keys_only() {
    let mut workspace = empty();
    let first = open(&mut workspace, "a");
    workspace.set_modal(true);

    send(&mut workspace, Message::TabMenuKey(first));

    assert_eq!(workspace.open_tab_menu(), None, "a key under a modal");
}

#[test]
fn a_bell_marks_a_background_tab_until_it_is_shown() {
    let mut workspace = empty();
    let first = open(&mut workspace, "a");
    let second = open(&mut workspace, "b");

    workspace.ring_bell(second);
    assert!(
        !tab_of(&workspace, second).bell(),
        "the active tab is in view"
    );

    workspace.ring_bell(first);
    workspace.ring_bell(first);
    assert!(tab_of(&workspace, first).bell());

    let pane = workspace.tiling.focus();
    send(&mut workspace, Message::TabPressed(pane, first));
    assert!(
        !tab_of(&workspace, first).bell(),
        "showing the tab answers the bell"
    );
}

#[test]
fn new_output_marks_a_background_tab_blue_until_it_is_shown() {
    use crate::theme::TabStatus;

    let mut workspace = empty();
    let first = open(&mut workspace, "a");
    let second = open(&mut workspace, "b");
    let live = TabSignal {
        connection: ConnState::Live,
        prompting: false,
    };
    workspace.set_tab_signals(|_| live);
    let status = |workspace: &Workspace, id| tab_of(workspace, id).status();

    workspace.mark_changed(second);
    assert_eq!(status(&workspace, second), TabStatus::Active, "in view");

    workspace.mark_changed(first);
    workspace.mark_changed(first);
    assert!(tab_of(&workspace, first).changed());
    assert_eq!(status(&workspace, first), TabStatus::Changed);

    let pane = workspace.tiling.focus();
    send(&mut workspace, Message::TabPressed(pane, first));
    assert!(
        !tab_of(&workspace, first).changed(),
        "showing the tab clears it"
    );
    assert_eq!(status(&workspace, first), TabStatus::Active);
}

#[test]
fn tab_signals_reach_every_tab_and_are_replaced_on_each_push() {
    let mut workspace = empty();
    let (a, b) = (open(&mut workspace, "a"), open(&mut workspace, "b"));
    let waiting = TabSignal {
        connection: ConnState::Connecting,
        prompting: true,
    };
    let signal_of = |workspace: &Workspace| [a, b].map(|id| tab_of(workspace, id).status());

    workspace.set_tab_signals(|id| {
        if id == a {
            waiting
        } else {
            TabSignal::default()
        }
    });
    assert_eq!(
        signal_of(&workspace),
        [
            crate::theme::TabStatus::Waiting,
            crate::theme::TabStatus::Neutral
        ]
    );

    workspace.set_tab_signals(|_| TabSignal::default());
    assert_eq!(
        signal_of(&workspace),
        [crate::theme::TabStatus::Neutral; 2],
        "answering the prompt makes the tab neutral again"
    );
}

#[test]
fn a_down_session_marks_its_terminal_ended_and_a_reconnect_clears_it() {
    let mut workspace = empty();
    let shell = workspace.open_terminal("shell", None, Terminal::interim(policy()));
    let other = open(&mut workspace, "files");
    let ended = |workspace: &Workspace| {
        tab_of(workspace, shell)
            .content()
            .terminal()
            .expect("terminal")
            .is_session_ended()
    };
    let state = |connection| TabSignal {
        connection,
        prompting: false,
    };

    assert!(!ended(&workspace));
    workspace.set_tab_signals(|_| state(ConnState::Live));
    assert!(!ended(&workspace));
    workspace.set_tab_signals(|_| state(ConnState::Down));
    assert!(ended(&workspace));
    assert!(tab_of(&workspace, other).content().terminal().is_none());
    workspace.set_tab_signals(|_| state(ConnState::Connecting));
    assert!(!ended(&workspace), "reconnecting is not down");
    workspace.set_tab_signals(|_| state(ConnState::Down));
    workspace.set_tab_signals(|_| TabSignal::default());
    assert!(!ended(&workspace), "a tab that is no session is not ended");
}

#[test]
fn broadcast_members_are_replaced_not_added_to() {
    let mut workspace = empty();
    let (a, b) = (open(&mut workspace, "a"), open(&mut workspace, "b"));
    let marked = |workspace: &Workspace| [a, b].map(|id| tab_of(workspace, id).broadcast_member());

    workspace.set_broadcast_members(&HashSet::from([a]));
    assert_eq!(marked(&workspace), [true, false]);

    workspace.set_broadcast_members(&HashSet::from([b]));
    assert_eq!(marked(&workspace), [false, true]);

    workspace.set_broadcast_members(&HashSet::new());
    assert_eq!(marked(&workspace), [false, false]);
}

/// `tabs` real terminals spread over `tiles` tiles.
fn with_terminals(tiles: usize, tabs_per_tile: usize) -> Workspace {
    let mut workspace = empty();
    for tile in 0..tiles {
        if tile > 0 {
            let focus = workspace.tiling.focus();
            let axis = if tile % 2 == 0 {
                Axis::Horizontal
            } else {
                Axis::Vertical
            };
            workspace.tiling.split(focus, axis).expect("split");
        }
        for _ in 0..tabs_per_tile {
            let pane = workspace.tiling.focus();
            workspace.open_new_terminal(pane);
        }
    }
    workspace
}

/// How many controls in the workspace view open a new tab in `pane`: the tile's `+`, plus
/// the New connection button when the tile is empty.
fn new_tab_controls(workspace: &Workspace, pane: Pane) -> usize {
    use crate::panels::focus_probe::Probe;

    Probe::new(workspace.view(TerminalTheme::default()))
        .activate_each(Named::Enter)
        .iter()
        .flatten()
        .filter(|message| matches!(message, Message::NewTab(target) if *target == pane))
        .count()
}

#[test]
fn a_new_workspace_has_no_tab_and_offers_a_new_connection() {
    let mut workspace = Workspace::new(policy());
    let pane = workspace.focused_pane();

    assert_eq!(workspace.tabs().count(), 0);
    assert_eq!(workspace.tile_count(), 1);
    assert!(workspace.active_tab().is_none());
    assert_eq!(workspace.live_tracker().live(), 0);
    assert_eq!(
        new_tab_controls(&workspace, pane),
        2,
        "the tile's + and the empty-tile button"
    );

    let task = workspace.update(Message::NewTab(pane));
    assert_eq!(workspace.prompt_pane(), Some(pane));
    assert_eq!(task.units(), 1, "the prompt takes the keyboard");
}

#[test]
fn the_keyboard_actions_on_the_empty_tile_do_nothing() {
    let mut workspace = Workspace::new(policy());

    for action in [Action::CloseTab, Action::NextTab, Action::PreviousTab] {
        send(&mut workspace, Message::Action(action));
    }

    assert_eq!(workspace.tile_count(), 1);
    assert_eq!(workspace.tabs().count(), 0);
    assert!(workspace.take_events().is_empty());

    send(&mut workspace, Message::Action(Action::NewTab));
    assert_eq!(workspace.prompt_pane(), Some(workspace.focused_pane()));
}

const OPENED: usize = 12;

#[test]
fn closing_every_tab_with_its_button_drops_every_terminal() {
    let mut workspace = with_terminals(3, OPENED / 3);
    assert_eq!(workspace.live_tracker().live(), OPENED);
    assert_eq!(workspace.tile_count(), 3);

    let ids: Vec<TabId> = workspace.tabs().map(Tab::id).collect();
    for id in ids {
        send(&mut workspace, Message::CloseTab(id));
    }

    assert_eq!(workspace.live_tracker().live(), 0);
    assert_eq!(workspace.tabs().count(), 0);
    assert_eq!(closed(&workspace.take_events()), OPENED);
    assert_eq!(workspace.tile_count(), 1, "the last tile stays");
}

#[test]
fn closing_every_tile_drops_every_terminal() {
    let mut workspace = with_terminals(4, OPENED / 4);
    assert_eq!(workspace.live_tracker().live(), OPENED);

    let panes: Vec<Pane> = workspace.tiling.tiles().map(|(pane, _)| pane).collect();
    for pane in panes {
        send(&mut workspace, Message::CloseTile(pane));
    }

    assert_eq!(workspace.live_tracker().live(), 0);
    assert_eq!(closed(&workspace.take_events()), OPENED);
    assert_eq!(workspace.tile_count(), 1);
}

#[test]
fn close_all_drops_every_terminal() {
    let mut workspace = with_terminals(3, OPENED / 3);
    assert_eq!(workspace.live_tracker().live(), OPENED);

    send(&mut workspace, Message::CloseAll);

    assert_eq!(workspace.live_tracker().live(), 0);
    assert_eq!(closed(&workspace.take_events()), OPENED);
    assert_eq!(workspace.tile_count(), 1);
}

#[test]
fn closing_tabs_with_the_keyboard_drops_them_too() {
    let mut workspace = with_terminals(2, 3);
    assert_eq!(workspace.live_tracker().live(), 6);

    for _ in 0..6 {
        send(&mut workspace, Message::Action(Action::CloseTab));
    }

    assert_eq!(workspace.live_tracker().live(), 0);
    assert_eq!(closed(&workspace.take_events()), 6);
}

#[test]
fn restoring_a_layout_drops_the_tabs_it_replaces() {
    let dir = tempfile::tempdir().expect("tempdir");
    let mut first = empty();
    first.load_persisted(dir.path());
    open(&mut first, "a");
    open(&mut first, "b");

    let mut second = with_terminals(2, 2);
    second.load_persisted(dir.path());
    assert!(second.persistence.offer.is_some());
    assert_eq!(second.live_tracker().live(), 4);
    second.take_events();

    send(&mut second, Message::RestoreAccepted);

    assert_eq!(
        second.live_tracker().live(),
        2,
        "only the restored tabs live"
    );
    assert_eq!(
        closed(&second.take_events()),
        4,
        "each replaced tab is reported so its session can be torn down"
    );
}

#[test]
fn a_dropped_workspace_leaves_no_live_tabs() {
    let workspace = with_terminals(2, 3);
    let tracker = workspace.live_tracker().clone();
    assert_eq!(tracker.live(), 6);

    drop(workspace);

    assert_eq!(tracker.live(), 0);
}

#[test]
fn detaching_keeps_the_tab_alive_and_reports_no_close() {
    let mut workspace = empty();
    let keep = open(&mut workspace, "keep");
    let moved = workspace.open_content("moved", Some("s".into()), placeholder());

    let detached = workspace.detach_tab(moved).expect("detached");
    assert_eq!(detached.title(), "moved");
    assert_eq!(detached.session(), Some("s"));
    assert_eq!(
        workspace.live_tracker().live(),
        2,
        "still alive, just not shown"
    );
    assert!(workspace.take_events().is_empty());
    assert_eq!(workspace.tabs().map(Tab::id).collect::<Vec<_>>(), [keep]);

    let attached = workspace.attach_tab(detached);
    assert_eq!(attached, moved);
    assert_eq!(workspace.tabs().count(), 2);
}

fn drag_tab(workspace: &mut Workspace, pane: Pane, tab: TabId, target: DropTarget) {
    send(workspace, Message::TabPressed(pane, tab));
    send(workspace, Message::DragMoved(Point::new(100.0, 100.0)));
    send(workspace, Message::DragMoved(Point::new(160.0, 100.0)));
    send(workspace, Message::DragOver(target));
    send(workspace, Message::DragReleased);
}

/// A workspace of `count` tabs whose bar has already been scrolled to the active one.
fn crowded(count: usize) -> (Workspace, Pane, Vec<TabId>) {
    let mut workspace = empty();
    let tabs = (0..count)
        .map(|n| open(&mut workspace, &format!("tab {n}")))
        .collect();
    let pane = workspace.tiling.focus();
    send(&mut workspace, Message::Focus(pane));
    (workspace, pane, tabs)
}

#[test]
fn activating_a_tab_scrolls_the_bar_to_it() {
    let (mut workspace, pane, tabs) = crowded(30);

    let task = workspace.update(Message::TabPressed(pane, tabs[0]));
    assert_eq!(task.units(), 1, "scroll to the first tab");
    send(&mut workspace, Message::DragCancelled);

    let task = workspace.update(Message::TabPressed(pane, tabs[0]));
    assert_eq!(task.units(), 0, "already revealed");
    send(&mut workspace, Message::DragCancelled);

    let task = workspace.update(Message::TabPressed(pane, tabs[29]));
    assert_eq!(task.units(), 1, "scroll to the 30th tab");
}

#[test]
fn the_keyboard_scrolls_the_bar_too() {
    let (mut workspace, _, _) = crowded(30);

    let next = workspace.update(Message::Action(Action::NextTab));

    assert_eq!(next.units(), 1);
}

fn prompt(workspace: &mut Workspace, message: connect_bar::Message) {
    send(workspace, Message::ConnectBar(message));
}

fn terminal_focused(workspace: &Workspace) -> bool {
    workspace
        .active_tab()
        .and_then(|tab| tab.content().terminal())
        .is_some_and(Terminal::is_focused)
}

#[test]
fn a_new_tab_is_the_connect_prompt_not_a_terminal_and_escape_closes_it() {
    let mut workspace = empty();
    let pane = workspace.focused_pane();

    let task = workspace.update(Message::NewTab(pane));

    assert_eq!(workspace.tabs().count(), 0, "no interim terminal");
    assert_eq!(workspace.prompt_pane(), Some(pane));
    assert!(workspace.prompt_has_focus());
    assert_eq!(task.units(), 1, "its input takes the keyboard");
    drop(workspace.view(TerminalTheme::default()));

    prompt(&mut workspace, connect_bar::Message::Escape);
    assert_eq!(workspace.prompt_pane(), None);
    assert!(workspace.take_events().is_empty());
}

#[test]
fn the_shortcut_covers_the_active_terminal_which_gets_the_keyboard_back_on_escape() {
    let mut workspace = with_terminals(1, 1);
    assert!(terminal_focused(&workspace));

    let _ = workspace.update(Message::Action(Action::NewTab));

    assert_eq!(workspace.tabs().count(), 1);
    assert_eq!(workspace.prompt_pane(), Some(workspace.focused_pane()));
    assert!(
        !terminal_focused(&workspace),
        "no typing into the hidden tab"
    );

    prompt(&mut workspace, connect_bar::Message::Escape);
    assert!(terminal_focused(&workspace));
}

#[test]
fn the_prompt_asks_the_host_for_a_session_or_a_host_with_its_tile_focused() {
    let mut workspace = with_terminals(2, 1);
    let first = workspace
        .tiling
        .tiles()
        .map(|(pane, _)| pane)
        .next()
        .expect("tile");
    assert_ne!(workspace.focused_pane(), first);
    let saved = ConnectMatch {
        id: SessionId::random(),
        name: "web".into(),
        host: "web.example".into(),
        protocol: "SSH",
        parent: Some("prod".into()),
    };

    send(&mut workspace, Message::NewTab(first));
    assert_eq!(workspace.focused_pane(), first);
    prompt(&mut workspace, connect_bar::Message::Input("we".into()));
    assert_eq!(workspace.take_prompt_query().as_deref(), Some("we"));
    workspace.set_prompt_matches(vec![saved.clone()]);
    prompt(&mut workspace, connect_bar::Message::Submit);

    assert_eq!(workspace.take_events(), [Event::OpenSession(saved.id)]);
    assert_eq!(workspace.prompt_pane(), None);
    assert_eq!(workspace.focused_pane(), first);

    send(&mut workspace, Message::NewTab(first));
    prompt(
        &mut workspace,
        connect_bar::Message::Input("bob@db:2222".into()),
    );
    workspace.set_prompt_matches(Vec::new());
    prompt(&mut workspace, connect_bar::Message::Submit);
    assert_eq!(
        workspace.take_events(),
        [Event::ConnectRequested(QuickConnect {
            protocol: crate::panels::session_tree::QuickProtocol::Ssh,
            username: Some("bob".into()),
            host: "db".into(),
            port: 2222,
            port_typed: true,
        })]
    );
}

#[test]
fn moving_to_another_tile_closes_the_prompt() {
    let mut workspace = with_terminals(2, 1);
    let panes: Vec<Pane> = workspace.tiling.tiles().map(|(pane, _)| pane).collect();

    send(&mut workspace, Message::NewTab(panes[0]));
    prompt(&mut workspace, connect_bar::Message::Input("typed".into()));
    send(&mut workspace, Message::Focus(panes[1]));

    assert_eq!(workspace.prompt_pane(), None);
    send(&mut workspace, Message::NewTab(panes[0]));
    assert_eq!(workspace.take_prompt_query(), None, "a fresh prompt");
}

#[test]
fn pressing_a_tab_closes_the_connect_prompt_and_shows_that_tab() {
    let mut workspace = with_terminals(1, 2);
    let pane = workspace.focused_pane();
    let tabs: Vec<TabId> = workspace.tabs().map(Tab::id).collect();
    assert_eq!(workspace.active_tab().map(Tab::id), Some(tabs[1]));

    // The other tab, then the one that is already active.
    for pressed in [tabs[0], tabs[0]] {
        send(&mut workspace, Message::NewTab(pane));
        prompt(&mut workspace, connect_bar::Message::Input("typed".into()));
        assert_eq!(workspace.prompt_pane(), Some(pane));

        send(&mut workspace, Message::TabPressed(pane, pressed));

        assert_eq!(workspace.prompt_pane(), None);
        assert_eq!(workspace.active_tab().map(Tab::id), Some(pressed));
        assert!(
            terminal_focused(&workspace),
            "the shown tab has the keyboard"
        );
    }
    send(&mut workspace, Message::NewTab(pane));
    assert_eq!(
        workspace.take_prompt_query(),
        None,
        "what was typed is gone"
    );
}

#[test]
fn escape_closes_the_connect_prompt_whichever_control_has_the_focus() {
    let mut workspace = with_terminals(1, 1);
    let pane = workspace.focused_pane();
    let window = window::Id::unique();
    let escape = iced::Event::Keyboard(press(Key::Named(Named::Escape), Modifiers::empty()));
    let heard = |workspace: &Workspace| {
        deliver(
            workspace.subscription(),
            window,
            std::slice::from_ref(&escape),
        )
    };
    assert!(heard(&workspace).is_empty(), "no prompt: nothing to close");

    send(&mut workspace, Message::NewTab(pane));
    prompt(&mut workspace, connect_bar::Message::Focused(false));
    let messages = heard(&workspace);
    assert!(
        matches!(
            messages.as_slice(),
            [(Some(from), Message::ConnectBar(connect_bar::Message::Escape))] if *from == window
        ),
        "the prompt hears Escape: {}",
        messages.len()
    );
    for (_, message) in messages {
        send(&mut workspace, message);
    }
    assert_eq!(workspace.prompt_pane(), None);
    assert!(heard(&workspace).is_empty(), "closed: no longer listening");

    send(&mut workspace, Message::NewTab(pane));
    workspace.set_modal(true);
    assert!(heard(&workspace).is_empty(), "a modal owns the keyboard");
}

#[test]
fn an_escape_a_control_already_used_does_not_close_the_prompt_twice() {
    let window = window::Id::unique();
    let escape = iced::Event::Keyboard(press(Key::Named(Named::Escape), Modifiers::empty()));

    assert!(prompt_event(escape.clone(), event::Status::Captured, window).is_none());
    assert!(prompt_event(escape, event::Status::Ignored, window).is_some());
    let typed = iced::Event::Keyboard(press(Key::Named(Named::Enter), Modifiers::empty()));
    assert!(prompt_event(typed, event::Status::Ignored, window).is_none());
}

#[test]
fn a_tab_opened_by_the_host_is_scrolled_to_on_the_next_update() {
    let (mut workspace, pane, _) = crowded(30);
    open(&mut workspace, "from a session");

    let task = workspace.update(Message::Focus(pane));

    assert_eq!(task.units(), 1);
}

#[test]
fn a_dragged_tab_scrolls_the_bar_once_per_slot_it_enters() {
    let (mut workspace, pane, tabs) = crowded(30);
    send(&mut workspace, Message::TabPressed(pane, tabs[29]));
    send(&mut workspace, Message::DragMoved(Point::new(100.0, 100.0)));
    send(&mut workspace, Message::DragMoved(Point::new(160.0, 100.0)));
    let slot = |index| DropTarget::Tab { tile: pane, index };

    assert_eq!(workspace.update(Message::DragOver(slot(3))).units(), 1);
    assert_eq!(
        workspace.update(Message::DragOver(slot(3))).units(),
        0,
        "the pointer moving inside the slot"
    );
    assert_eq!(workspace.update(Message::DragOver(slot(4))).units(), 1);
    let zone = DropTarget::Zone {
        tile: pane,
        zone: DropZone::Center,
    };
    assert_eq!(workspace.update(Message::DragOver(zone)).units(), 0);

    send(&mut workspace, Message::DragOver(slot(3)));
    send(&mut workspace, Message::DragReleased);
    assert_eq!(
        workspace.tiling.tile(pane).map(Tile::active_index),
        Some(3),
        "the drop slot is the tab's index, wherever the bar is scrolled"
    );
}

#[test]
fn a_wheel_turn_the_bar_did_not_use_scrolls_it_sideways() {
    let (mut workspace, pane, _) = crowded(30);

    assert_eq!(
        workspace.update(Message::TabBarWheel(pane, 60.0)).units(),
        1
    );
    assert_eq!(workspace.update(Message::TabBarWheel(pane, 0.0)).units(), 0);
}

#[test]
fn a_tile_shown_again_after_a_maximize_gets_its_tab_scroll_back() {
    let (mut workspace, pane, _) = crowded(30);
    send(&mut workspace, Message::Split(pane, Axis::Vertical));
    let other = workspace.tiling.focus();
    assert_ne!(other, pane);

    let recorded = workspace.update(Message::TabBarScrolled(pane, 120.0));
    assert_eq!(recorded.units(), 0, "recording an offset scrolls nothing");
    assert_eq!(workspace.tab_offsets.get(&pane), Some(&120.0));

    let hidden = workspace.update(Message::ToggleMaximize(other));
    assert_eq!(workspace.tiling.maximized(), Some(other));
    assert_eq!(
        hidden.units(),
        0,
        "nothing to scroll while the tile is hidden"
    );

    let shown = workspace.update(Message::ToggleMaximize(other));
    assert_eq!(workspace.tiling.maximized(), None);
    assert_eq!(shown.units(), 1, "the scrolled tile is scrolled back");
    assert_eq!(workspace.tab_offsets.get(&pane), Some(&120.0));
}

#[test]
fn restoring_a_maximize_scrolls_no_tile_that_was_never_scrolled() {
    let (mut workspace, pane, _) = crowded(30);
    send(&mut workspace, Message::Split(pane, Axis::Vertical));
    let other = workspace.tiling.focus();
    send(&mut workspace, Message::TabBarScrolled(pane, 0.0));

    send(&mut workspace, Message::ToggleMaximize(other));
    let shown = workspace.update(Message::ToggleMaximize(other));

    assert_eq!(shown.units(), 0);
}

#[test]
fn a_closed_tile_forgets_its_tab_scroll() {
    let (mut workspace, pane, _) = crowded(30);
    send(&mut workspace, Message::Split(pane, Axis::Vertical));
    let other = workspace.tiling.focus();
    send(&mut workspace, Message::TabBarScrolled(other, 40.0));
    assert!(workspace.tab_offsets.contains_key(&other));

    workspace.close_tile(other);

    assert!(!workspace.tab_offsets.contains_key(&other));
}

#[test]
fn dragging_a_tab_onto_a_tile_edge_tiles_it_into_a_new_pane() {
    let mut workspace = empty();
    open(&mut workspace, "a");
    let dragged = open(&mut workspace, "b");
    let pane = workspace.tiling.focus();

    drag_tab(
        &mut workspace,
        pane,
        dragged,
        DropTarget::Zone {
            tile: pane,
            zone: DropZone::Right,
        },
    );

    assert_eq!(workspace.tile_count(), 2);
    assert_eq!(titles(&workspace), [vec!["a"], vec!["b"]]);
    assert_eq!(workspace.active_tab().map(Tab::id), Some(dragged));
    assert!(workspace.drag.is_none());
    assert_eq!(workspace.live_tracker().live(), 2, "moving closes nothing");
    assert!(workspace.take_events().is_empty());
}

#[test]
fn dragging_a_tab_onto_another_tab_reorders_it() {
    let mut workspace = empty();
    let first = open(&mut workspace, "a");
    open(&mut workspace, "b");
    open(&mut workspace, "c");
    let pane = workspace.tiling.focus();

    drag_tab(
        &mut workspace,
        pane,
        first,
        DropTarget::Tab {
            tile: pane,
            index: 2,
        },
    );

    assert_eq!(titles(&workspace), [vec!["b", "c", "a"]]);
}

#[test]
fn a_plain_click_on_a_tab_activates_it_and_never_restructures() {
    let mut workspace = empty();
    let first = open(&mut workspace, "a");
    open(&mut workspace, "b");
    let pane = workspace.tiling.focus();

    send(&mut workspace, Message::TabPressed(pane, first));
    send(&mut workspace, Message::DragMoved(Point::new(50.0, 50.0)));
    send(&mut workspace, Message::DragMoved(Point::new(52.0, 51.0)));
    send(
        &mut workspace,
        Message::DragOver(DropTarget::Zone {
            tile: pane,
            zone: DropZone::Left,
        }),
    );
    send(&mut workspace, Message::DragReleased);

    assert_eq!(workspace.active_tab().map(Tab::id), Some(first));
    assert_eq!(workspace.tile_count(), 1);
    assert_eq!(titles(&workspace), [vec!["a", "b"]]);
}

#[test]
fn escape_cancels_a_drag_without_moving_the_tab() {
    let mut workspace = empty();
    open(&mut workspace, "a");
    let dragged = open(&mut workspace, "b");
    let pane = workspace.tiling.focus();

    send(&mut workspace, Message::TabPressed(pane, dragged));
    send(&mut workspace, Message::DragMoved(Point::new(0.0, 0.0)));
    send(&mut workspace, Message::DragMoved(Point::new(90.0, 0.0)));
    send(
        &mut workspace,
        Message::DragOver(DropTarget::Zone {
            tile: pane,
            zone: DropZone::Right,
        }),
    );
    send(&mut workspace, Message::DragCancelled);
    send(&mut workspace, Message::DragReleased);

    assert_eq!(workspace.tile_count(), 1);
}

#[test]
fn releasing_a_tab_outside_the_window_emits_the_drag_out_event() {
    let mut workspace = empty();
    open(&mut workspace, "a");
    let dragged = open(&mut workspace, "b");
    let pane = workspace.tiling.focus();
    let window = window::Id::unique();

    send(&mut workspace, Message::TabPressed(pane, dragged));
    send(&mut workspace, Message::DragMoved(Point::new(0.0, 0.0)));
    send(&mut workspace, Message::DragMoved(Point::new(90.0, 0.0)));
    send(&mut workspace, Message::DragCursorLeft(window));
    send(&mut workspace, Message::DragMoved(Point::new(-40.0, 25.0)));
    send(&mut workspace, Message::DragReleased);

    assert_eq!(
        workspace.take_events(),
        [Event::TabDraggedOut {
            tab: dragged,
            window,
            at: Some(Point::new(-40.0, 25.0)),
        }]
    );
    assert_eq!(titles(&workspace), [vec!["a", "b"]], "nothing moved yet");
}

#[test]
fn closing_the_dragged_tab_ends_the_drag() {
    let mut workspace = empty();
    let dragged = open(&mut workspace, "a");
    let pane = workspace.tiling.focus();
    send(&mut workspace, Message::TabPressed(pane, dragged));

    send(&mut workspace, Message::CloseTab(dragged));

    assert!(workspace.drag.is_none());
}

#[test]
fn the_drag_state_reports_an_active_drag_outside_and_its_last_point() {
    let mut workspace = empty();
    let dragged = open(&mut workspace, "a");
    let pane = workspace.tiling.focus();
    let window = window::Id::unique();

    send(&mut workspace, Message::TabPressed(pane, dragged));
    assert_eq!(workspace.drag_state(), None, "a press is no drag yet");
    send(&mut workspace, Message::DragMoved(Point::new(0.0, 0.0)));
    send(&mut workspace, Message::DragMoved(Point::new(90.0, 0.0)));
    assert_eq!(
        workspace.drag_state(),
        Some((dragged, false, Some(Point::new(90.0, 0.0))))
    );
    send(&mut workspace, Message::DragCursorLeft(window));
    send(&mut workspace, Message::DragMoved(Point::new(-30.0, 5.0)));
    assert_eq!(
        workspace.drag_state(),
        Some((dragged, true, Some(Point::new(-30.0, 5.0))))
    );

    workspace.set_outgoing_drop(Some("there".to_owned()));
    send(&mut workspace, Message::DragCancelled);
    assert_eq!(workspace.drag_state(), None);
    assert_eq!(workspace.outgoing_drop(), None, "the drag ended");
}

#[test]
fn the_drop_cues_are_drawn_over_the_workspace_only_while_set() {
    use crate::panels::row_cues::{insertion_line_color, paint};

    let catalog = crate::theme::ThemeCatalog::builtin();
    let theme = catalog.themes()[0].iced();
    let background = theme.palette().background;
    let line = paint::rgb8(insertion_line_color(&theme));
    let fill = paint::rgb8(crate::theme::Derived::drop_fill(&theme, true));
    let mut workspace = empty();
    // The left and right edge halfway down, and how many pixels show the label's fill.
    let draw = |workspace: &Workspace| {
        let image = paint::render(
            workspace.view(TerminalTheme::default()),
            &theme,
            iced::Size::new(400, 300),
            background,
        );
        let filled = (0..300)
            .flat_map(|y| (0..400).map(move |x| (x, y)))
            .filter(|&(x, y)| image.rgb(x, y) == fill)
            .count();
        (image.rgb(0, 150), image.rgb(399, 150), filled)
    };

    let (left, right, plain) = draw(&workspace);
    assert_ne!(left, line);
    assert_ne!(right, line);

    workspace.set_incoming_drop(true);
    let (left, right, filled) = draw(&workspace);
    assert_eq!((left, right), (line, line), "the target is outlined");
    assert!(filled > plain + 100, "the target shows its label");

    workspace.set_incoming_drop(false);
    workspace.set_outgoing_drop(Some(strings::TAB_DROP_NEW_WINDOW.to_owned()));
    let (left, _, filled) = draw(&workspace);
    assert_ne!(left, line, "the source is not outlined");
    assert!(filled > plain + 100, "the source shows its label");

    workspace.set_outgoing_drop(None);
    assert_eq!(draw(&workspace).2, plain, "nothing is left once cleared");
}

/// A display and a terminal never both have the keyboard.
#[test]
fn a_clicked_display_takes_the_keyboard_from_the_terminal_and_gives_it_back() {
    let mut workspace = empty();
    let display_tab = workspace.open_content(
        "desk",
        None,
        Content::RemoteDisplay(Box::new(RemoteDisplay::blank())),
    );
    let display_pane = workspace.tiling.focus();
    send(&mut workspace, Message::Split(display_pane, Axis::Vertical));
    let terminal_pane = workspace.tiling.focus();
    assert_ne!(terminal_pane, display_pane);
    workspace.open_new_terminal(terminal_pane);
    let terminal_focused = |workspace: &Workspace| {
        workspace
            .active_tab()
            .and_then(|tab| tab.content().terminal())
            .is_some_and(Terminal::is_focused)
    };
    let display_has_keyboard = |workspace: &mut Workspace| {
        workspace
            .display_mut(display_tab)
            .is_some_and(|display| display.has_keyboard())
    };
    assert!(terminal_focused(&workspace));

    let click = workspace
        .display_mut(display_tab)
        .map(|display| display.click_message())
        .expect("display");
    assert!(Message::RemoteDisplay(click.clone()).claims_keyboard());
    send(&mut workspace, Message::RemoteDisplay(click));

    assert_eq!(
        workspace.tiling.focus(),
        display_pane,
        "the click focuses its tile"
    );
    assert!(display_has_keyboard(&mut workspace));
    send(&mut workspace, Message::Focus(terminal_pane));
    assert!(terminal_focused(&workspace));
    assert!(
        !display_has_keyboard(&mut workspace),
        "moving to another tile takes the keyboard from the display"
    );
}

/// A chrome that counts what reaches it.
struct CountingChrome {
    updates: std::rc::Rc<std::cell::Cell<u32>>,
    gained: std::rc::Rc<std::cell::Cell<u32>>,
}

impl Chrome for CountingChrome {
    fn kind(&self) -> &str {
        "stub"
    }

    fn view<'a>(&'a self, display: &'a RemoteDisplay) -> Element<'a, Message> {
        display.view().map(Message::RemoteDisplay)
    }

    fn update(&mut self, _message: &ChromeMessage) -> Task<Message> {
        self.updates.set(self.updates.get() + 1);
        Task::none()
    }

    fn keyboard_gained(&mut self) -> Task<Message> {
        self.gained.set(self.gained.get() + 1);
        Task::none()
    }
}

/// A protocol's chrome shares the display routing of every remote display tab, gets
/// its own messages, learns when the display takes the keyboard and names the tab in the
/// saved layout.
#[test]
fn a_display_tab_chrome_gets_its_messages_and_the_keyboard_notice() {
    let mut workspace = empty();
    let tab = workspace.open_content(
        "desk",
        None,
        Content::RemoteDisplay(Box::new(RemoteDisplay::blank())),
    );
    let terminal = open(&mut workspace, "shell");
    let (updates, gained) = (
        std::rc::Rc::new(std::cell::Cell::new(0)),
        std::rc::Rc::new(std::cell::Cell::new(0)),
    );
    let chrome = || {
        Box::new(CountingChrome {
            updates: updates.clone(),
            gained: gained.clone(),
        })
    };
    assert!(
        !workspace.attach_chrome(terminal, chrome()),
        "terminals have none"
    );
    assert!(workspace.attach_chrome(tab, chrome()));
    assert!(workspace.display_tab_mut::<CountingChrome>(tab).is_some());
    let saved = format!("{:?}", SavedLayout::capture(&workspace.tiling));
    assert!(saved.contains("kind: \"stub\""), "{saved}");
    drop(workspace.view(TerminalTheme::default()));

    let (id, click) = {
        let display = workspace.display_mut(tab).expect("display");
        (display.id(), display.click_message())
    };
    send(&mut workspace, Message::RemoteDisplay(click.clone()));
    send(&mut workspace, Message::RemoteDisplay(click));
    assert_eq!(gained.get(), 1, "told once, when the keyboard was gained");
    let notices = workspace
        .take_events()
        .into_iter()
        .filter(|event| matches!(event, Event::KeyboardGained { tab: t } if *t == tab))
        .count();
    assert_eq!(notices, 1, "the host hears it once too");

    send(&mut workspace, Message::Chrome(ChromeMessage::new(id, ())));
    send(
        &mut workspace,
        Message::Chrome(ChromeMessage::new(id + 1000, ())),
    );
    assert_eq!(updates.get(), 1, "only the message for its display arrives");
}

#[test]
fn splitting_leaves_the_new_tile_empty() {
    for how in ["message", "action"] {
        let mut workspace = empty();
        let pane = workspace.tiling.focus();

        send(
            &mut workspace,
            if how == "message" {
                Message::Split(pane, Axis::Vertical)
            } else {
                Message::Action(Action::Split(Axis::Vertical))
            },
        );

        let new = workspace.focused_pane();
        assert_ne!(new, pane, "{how}: the new tile is focused");
        assert_eq!(workspace.tile_count(), 2, "{how}");
        assert_eq!(workspace.tabs().count(), 0, "{how}");
        assert!(workspace.active_tab().is_none(), "{how}");
        assert_eq!(workspace.live_tracker().live(), 0, "{how}");
        assert_eq!(new_tab_controls(&workspace, new), 2, "{how}: empty view");
        assert_eq!(workspace.tiling.splits()[0].ratio, 0.5, "{how}");
    }
}

#[test]
fn splitting_a_tile_with_a_tab_leaves_only_that_tab() {
    let mut workspace = empty();
    open(&mut workspace, "router");
    let pane = workspace.tiling.focus();

    send(&mut workspace, Message::Split(pane, Axis::Vertical));

    assert_eq!(workspace.tile_count(), 2);
    assert_eq!(workspace.tabs().count(), 1);
    let mut all = titles(&workspace).concat();
    all.sort();
    assert_eq!(all, ["router"], "no Terminal tab appears");
    assert_eq!(
        new_tab_controls(&workspace, pane),
        1,
        "the tab keeps its tile"
    );
}

#[test]
fn closing_the_empty_split_tile_returns_to_the_original_tile() {
    let mut workspace = empty();
    open(&mut workspace, "router");
    let original = workspace.tiling.focus();
    send(&mut workspace, Message::Split(original, Axis::Vertical));
    let new = workspace.focused_pane();
    assert_ne!(new, original);

    send(&mut workspace, Message::CloseTile(new));

    assert_eq!(workspace.tile_count(), 1);
    assert_eq!(workspace.focused_pane(), original);
    assert_eq!(workspace.tabs().count(), 1);
}

#[test]
fn dragging_a_divider_resizes_and_is_clamped() {
    let mut workspace = empty();
    let pane = workspace.tiling.focus();
    send(&mut workspace, Message::Split(pane, Axis::Vertical));
    let split = workspace.tiling.splits()[0].id;

    send(
        &mut workspace,
        Message::Resized(pane_grid::ResizeEvent { split, ratio: 0.8 }),
    );
    assert_eq!(workspace.tiling.splits()[0].ratio, 0.8);

    send(
        &mut workspace,
        Message::Resized(pane_grid::ResizeEvent { split, ratio: 0.0 }),
    );
    assert_eq!(workspace.tiling.splits()[0].ratio, tiling::MIN_RATIO);
}

#[test]
fn maximizing_and_restoring_keeps_every_terminal_alive() {
    let mut workspace = with_terminals(3, 2);
    let tracker = workspace.live_tracker().clone();
    let before = titles(&workspace);
    let pane = workspace.tiling.focus();

    send(&mut workspace, Message::ToggleMaximize(pane));
    assert_eq!(workspace.tiling.maximized(), Some(pane));
    assert_eq!(tracker.live(), 6, "hidden tiles keep their terminals");
    drop(workspace.view(TerminalTheme::default()));

    send(&mut workspace, Message::ToggleMaximize(pane));
    assert_eq!(workspace.tiling.maximized(), None);
    assert_eq!(tracker.live(), 6);
    assert_eq!(titles(&workspace), before);
}

#[test]
fn focus_shortcuts_move_between_tiles_and_tabs() {
    let mut workspace = empty();
    let left = workspace.tiling.focus();
    open(&mut workspace, "a");
    open(&mut workspace, "b");
    send(&mut workspace, Message::Split(left, Axis::Vertical));
    let right = workspace.tiling.focus();
    assert_ne!(left, right);

    send(
        &mut workspace,
        Message::Action(Action::Focus(Direction::Left)),
    );
    assert_eq!(workspace.tiling.focus(), left);
    send(&mut workspace, Message::Action(Action::PreviousTab));
    assert_eq!(workspace.active_tab().map(Tab::title), Some("a"));
    send(&mut workspace, Message::Action(Action::NextTab));
    assert_eq!(workspace.active_tab().map(Tab::title), Some("b"));
    send(
        &mut workspace,
        Message::Action(Action::Focus(Direction::Right)),
    );
    assert_eq!(workspace.tiling.focus(), right);
}

/// A workspace with two tiles, three tabs (one of an unknown kind),
/// session keys and a moved divider.
fn arranged(dir: &Path) -> Workspace {
    let mut workspace = empty();
    workspace.load_persisted(dir);
    let left = workspace.tiling.focus();
    workspace.open_content("router", Some("session-1".into()), placeholder());
    workspace.open_content("switch", Some("session-2".into()), placeholder());
    send(&mut workspace, Message::Split(left, Axis::Vertical));
    workspace.open_content("desk", None, Content::Placeholder { kind: "rdp".into() });
    let split = workspace.tiling.splits()[0].id;
    send(
        &mut workspace,
        Message::Resized(pane_grid::ResizeEvent { split, ratio: 0.3 }),
    );
    send(&mut workspace, Message::PersistTick);
    workspace
}

#[test]
fn a_relaunch_offers_and_restores_the_same_tabs_tiles_and_bindings() {
    let dir = tempfile::tempdir().expect("tempdir");
    let before = arranged(dir.path());
    let expected = SavedLayout::capture(&before.tiling);
    assert_eq!(expected.tab_count(), 3);
    assert_eq!(expected.tile_count(), 2);

    let mut relaunched = Workspace::new(policy());
    relaunched.load_persisted(dir.path());
    assert!(
        relaunched.persistence.offer.is_some(),
        "the layout is offered"
    );
    drop(relaunched.view(TerminalTheme::default()));
    send(&mut relaunched, Message::RestoreAccepted);

    assert!(relaunched.persistence.offer.is_none());
    assert_eq!(SavedLayout::capture(&relaunched.tiling), expected);
    let sessions: Vec<Option<&str>> = relaunched.tabs().map(Tab::session).collect();
    assert!(sessions.contains(&Some("session-1")) && sessions.contains(&Some("session-2")));
    let kinds: Vec<&str> = relaunched.tabs().map(|tab| tab.content().kind()).collect();
    assert!(kinds.contains(&"rdp"), "unknown kinds become placeholders");
    assert!(relaunched.take_events().contains(&Event::LayoutRestored));
    assert_eq!(relaunched.tiling.splits()[0].ratio, 0.3);
}

#[test]
fn rebinding_a_tab_moves_its_number_title_and_saved_key_and_keeps_its_content() {
    let dir = tempfile::tempdir().expect("tempdir");
    let mut workspace = empty();
    workspace.load_persisted(dir.path());
    let adhoc = workspace.open_content("quick", Some("quick:ssh:h:22".into()), placeholder());
    let saved = workspace.open_content("router", Some("session-1".into()), placeholder());
    let number = |workspace: &Workspace, id| {
        workspace
            .tabs()
            .find(|tab| tab.id() == id)
            .and_then(|tab| tab.number())
            .map(|badge| (badge.number, badge.of))
    };
    assert_eq!(number(&workspace, adhoc), None);

    assert!(workspace.rebind_tab_session(adhoc, "session-1".into(), "router"));

    assert_eq!(number(&workspace, adhoc), Some((2, 2)));
    assert_eq!(number(&workspace, saved), Some((1, 2)));
    let tab = workspace.tabs().find(|tab| tab.id() == adhoc).expect("tab");
    assert_eq!((tab.session(), tab.title()), (Some("session-1"), "router"));
    assert_eq!(tab.content().kind(), placeholder().kind());
    assert_eq!(workspace.live_tracker().live(), 2);
    let saved_keys = SavedLayout::capture(&workspace.tiling);
    let mut relaunched = Workspace::new(policy());
    relaunched.load_persisted(dir.path());
    send(&mut relaunched, Message::RestoreAccepted);
    assert_eq!(SavedLayout::capture(&relaunched.tiling), saved_keys);
    assert!(
        relaunched
            .tabs()
            .all(|tab| tab.session() == Some("session-1"))
    );
}

#[test]
fn a_one_time_tab_is_left_out_of_the_layout_until_it_is_saved() {
    let dir = tempfile::tempdir().expect("tempdir");
    let mut workspace = empty();
    workspace.load_persisted(dir.path());
    workspace.open_content("router", Some("session-1".into()), placeholder());
    workspace.open_content("switch", Some("session-2".into()), placeholder());
    let once = workspace.open_transient_content("router", Some("session-1".into()), placeholder());
    let mut plain = empty();
    plain.open_content("router", Some("session-1".into()), placeholder());
    plain.open_content("switch", Some("session-2".into()), placeholder());
    assert_eq!(
        format!("{:?}", SavedLayout::capture(&workspace.tiling)),
        format!("{:?}", SavedLayout::capture(&plain.tiling)),
        "the focused one-time tab is left out, the tab before it saved as the active one"
    );
    let saved = std::fs::read_to_string(dir.path().join("workspace-layout.toml"))
        .expect("the layout was saved");
    assert_eq!(saved.matches("session-1").count(), 1, "{saved}");
    let restored = |dir: &Path| {
        let mut relaunched = Workspace::new(policy());
        relaunched.load_persisted(dir);
        send(&mut relaunched, Message::RestoreAccepted);
        relaunched.tabs().count()
    };
    assert_eq!(restored(dir.path()), 2, "a restore drops the one-time tab");

    assert!(workspace.rebind_tab_session(once, "session-3".into(), "saved"));
    workspace.persist_now();
    assert_eq!(
        restored(dir.path()),
        3,
        "Save as new session keeps the tab from now on"
    );
}

#[test]
fn persist_now_writes_an_unchanged_layout_but_not_while_an_offer_is_open() {
    let dir = tempfile::tempdir().expect("tempdir");
    let mut workspace = arranged(dir.path());
    let file = dir.path().join("workspace-layout.toml");
    std::fs::remove_file(&file).expect("the layout was saved");

    workspace.persist();
    assert!(!file.exists(), "an unchanged layout is skipped");
    workspace.persist_now();
    assert!(
        file.exists(),
        "persist_now does not look at the change check"
    );

    std::fs::remove_file(&file).expect("saved again");
    workspace.persistence.offer = Some(SavedLayout::capture(&workspace.tiling));
    workspace.persist_now();
    assert!(!file.exists(), "the offer pause holds");
}

#[test]
fn the_tiles_start_at_the_top_edge_when_there_is_no_banner() {
    use crate::panels::row_cues::paint::{render, rgb8};
    use crate::theme::Derived;

    let mut workspace = empty();
    open(&mut workspace, "only");
    assert!(workspace.banner().is_none());
    for app_theme in crate::theme::ThemeCatalog::builtin().themes() {
        let theme = app_theme.iced();
        let image = render(
            workspace.view(TerminalTheme::default()),
            &theme,
            iced::Size::new(300, 200),
            theme.palette().background,
        );

        assert_eq!(
            image.rgb(150, 0),
            rgb8(Derived::border(&theme)),
            "{}",
            app_theme.id
        );
    }
}

/// The restore offer is reached by Tab and answered with Enter or Space, and it never takes
/// focus by itself: it is a question nobody asked in this session, and a terminal that has
/// the keyboard keeps it.
#[test]
fn the_restore_offer_works_from_the_keyboard_and_does_not_take_focus() {
    use iced::keyboard::key::Named;

    use crate::panels::focus_probe::Probe;

    let dir = tempfile::tempdir().expect("tempdir");
    drop(arranged(dir.path()));
    let mut relaunched = Workspace::new(policy());
    relaunched.load_persisted(dir.path());

    for key in [Named::Enter, Named::Space] {
        let banner = relaunched.banner().expect("the offer is shown");
        let mut probe = Probe::new(banner);
        assert_eq!(probe.focused_position(), None, "the offer takes no focus");
        let pressed: Vec<String> = probe
            .activate_each(key)
            .into_iter()
            .map(|messages| format!("{messages:?}"))
            .collect();
        assert_eq!(
            pressed,
            ["[RestoreAccepted]", "[RestoreDismissed]"],
            "{key:?}"
        );
    }
}

#[test]
fn dismissing_the_offer_starts_fresh_and_saves_the_fresh_layout() {
    let dir = tempfile::tempdir().expect("tempdir");
    drop(arranged(dir.path()));

    let mut relaunched = empty();
    relaunched.load_persisted(dir.path());
    open(&mut relaunched, "only");
    send(&mut relaunched, Message::RestoreDismissed);

    assert!(relaunched.persistence.offer.is_none());
    let saved = WorkspaceStore::open(dir.path())
        .expect("store")
        .load()
        .layout;
    assert_eq!(saved.map(|l| l.tab_count()), Some(1));
}

#[test]
fn nothing_is_saved_while_the_offer_is_open() {
    let dir = tempfile::tempdir().expect("tempdir");
    drop(arranged(dir.path()));
    let on_disk = WorkspaceStore::open(dir.path())
        .expect("store")
        .load()
        .layout;

    let mut relaunched = empty();
    relaunched.load_persisted(dir.path());
    open(&mut relaunched, "new");
    let pane = relaunched.tiling.focus();
    send(&mut relaunched, Message::NewTab(pane));

    let after = WorkspaceStore::open(dir.path())
        .expect("store")
        .load()
        .layout;
    assert_eq!(
        after, on_disk,
        "the saved layout survives until the user decides"
    );
}

#[test]
fn a_single_fresh_tab_is_not_worth_an_offer() {
    let dir = tempfile::tempdir().expect("tempdir");
    let mut first = empty();
    first.load_persisted(dir.path());
    open(&mut first, "only");
    assert!(
        WorkspaceStore::open(dir.path())
            .expect("store")
            .load()
            .layout
            .is_some()
    );

    let mut second = empty();
    second.load_persisted(dir.path());

    assert!(second.persistence.offer.is_none());
}

#[test]
fn a_corrupt_layout_file_means_a_fresh_start_with_a_notice() {
    let dir = tempfile::tempdir().expect("tempdir");
    std::fs::write(dir.path().join("workspace-layout.toml"), "not [ toml").expect("write");

    let mut workspace = empty();
    workspace.load_persisted(dir.path());

    assert!(workspace.persistence.offer.is_none());
    assert!(workspace.notice().is_some());
    drop(workspace.view(TerminalTheme::default()));
    open(&mut workspace, "a");
    open(&mut workspace, "b");
    let saved = WorkspaceStore::open(dir.path())
        .expect("store")
        .load()
        .layout;
    assert_eq!(saved.map(|l| l.tab_count()), Some(2), "saving works again");
    assert!(
        workspace.notice().is_none(),
        "a good save clears the notice"
    );
}

#[test]
fn divider_drags_are_saved_after_the_debounce_not_on_every_move() {
    let dir = tempfile::tempdir().expect("tempdir");
    let mut workspace = empty();
    workspace.load_persisted(dir.path());
    let pane = workspace.tiling.focus();
    send(&mut workspace, Message::Split(pane, Axis::Vertical));
    let split = workspace.tiling.splits()[0].id;
    let saved_ratio = || {
        let layout = WorkspaceStore::open(dir.path())
            .expect("store")
            .load()
            .layout;
        match layout.expect("saved").root {
            persist::SavedNode::Split { ratio, .. } => ratio,
            persist::SavedNode::Tile(_) => unreachable!("a split"),
        }
    };
    assert_eq!(saved_ratio(), 0.5);

    send(
        &mut workspace,
        Message::Resized(pane_grid::ResizeEvent { split, ratio: 0.7 }),
    );
    assert_eq!(saved_ratio(), 0.5, "not written on every pointer move");
    assert!(workspace.persistence.resize_dirty);

    send(&mut workspace, Message::PersistTick);
    assert_eq!(saved_ratio(), 0.7);
    assert!(!workspace.persistence.resize_dirty);
}

#[test]
fn a_workspace_without_a_store_never_touches_the_disk() {
    let mut workspace = empty();
    open(&mut workspace, "a");
    open(&mut workspace, "b");
    assert!(workspace.persistence.store.is_none());
    assert!(workspace.persistence.saved.is_none());
}

fn press(key: Key, modifiers: Modifiers) -> keyboard::Event {
    keyboard::Event::KeyPressed {
        key: key.clone(),
        modified_key: key,
        physical_key: key::Physical::Unidentified(key::NativeCode::Unidentified),
        location: Location::Standard,
        modifiers,
        text: None,
        repeat: false,
    }
}

fn chord(letter: &str) -> Option<Action> {
    shortcut(&press(
        Key::Character(letter.into()),
        Modifiers::CTRL | Modifiers::SHIFT,
    ))
}

#[test]
fn the_tab_and_tile_chords_map_to_their_actions() {
    assert_eq!(chord("t"), Some(Action::NewTab));
    assert_eq!(chord("T"), Some(Action::NewTab));
    assert_eq!(chord("w"), Some(Action::CloseTab));
    assert_eq!(chord("e"), Some(Action::Split(Axis::Vertical)));
    assert_eq!(chord("o"), Some(Action::Split(Axis::Horizontal)));
    assert_eq!(chord("x"), Some(Action::ToggleMaximize));
    assert_eq!(chord("l"), None, "Ctrl+Shift+L reaches the terminal");
    assert_eq!(chord("k"), Some(Action::DisplayKeyboard));
    assert_eq!(chord("K"), Some(Action::DisplayKeyboard));
    assert_eq!(chord("q"), None);
}

#[test]
fn ctrl_tab_cycles_tabs_and_alt_shift_arrows_move_focus() {
    let tab = |modifiers| shortcut(&press(Key::Named(Named::Tab), modifiers));
    assert_eq!(tab(Modifiers::CTRL), Some(Action::NextTab));
    assert_eq!(
        tab(Modifiers::CTRL | Modifiers::SHIFT),
        Some(Action::PreviousTab)
    );
    assert_eq!(tab(Modifiers::empty()), None);

    let arrow = |named, modifiers| shortcut(&press(Key::Named(named), modifiers));
    let alt_shift = Modifiers::ALT | Modifiers::SHIFT;
    assert_eq!(
        arrow(Named::ArrowLeft, alt_shift),
        Some(Action::Focus(Direction::Left))
    );
    assert_eq!(
        arrow(Named::ArrowRight, alt_shift),
        Some(Action::Focus(Direction::Right))
    );
    assert_eq!(
        arrow(Named::ArrowUp, alt_shift),
        Some(Action::Focus(Direction::Up))
    );
    assert_eq!(
        arrow(Named::ArrowDown, alt_shift),
        Some(Action::Focus(Direction::Down))
    );
}

#[test]
fn keys_the_panel_framework_owns_are_never_claimed() {
    let ctrl_alt = Modifiers::CTRL | Modifiers::ALT;
    for named in [
        Named::ArrowLeft,
        Named::ArrowRight,
        Named::ArrowDown,
        Named::ArrowUp,
    ] {
        assert_eq!(
            shortcut(&press(Key::Named(named), ctrl_alt)),
            None,
            "{named:?}"
        );
        assert_eq!(
            shortcut(&press(Key::Named(named), Modifiers::ALT)),
            None,
            "{named:?}"
        );
    }
    assert_eq!(
        shortcut(&press(Key::Named(Named::F6), Modifiers::empty())),
        None
    );
    assert_eq!(
        shortcut(&press(Key::Named(Named::F6), Modifiers::SHIFT)),
        None
    );
    assert_eq!(
        shortcut(&press(Key::Named(Named::Escape), Modifiers::empty())),
        None
    );
}

#[test]
fn plain_typing_and_plain_ctrl_letters_reach_the_terminal() {
    assert_eq!(
        shortcut(&press(Key::Character("t".into()), Modifiers::empty())),
        None
    );
    assert_eq!(
        shortcut(&press(Key::Character("t".into()), Modifiers::CTRL)),
        None
    );
    assert_eq!(
        shortcut(&press(Key::Character("w".into()), Modifiers::CTRL)),
        None
    );
}

#[test]
fn a_held_key_does_not_repeat_the_action() {
    let event = keyboard::Event::KeyPressed {
        key: Key::Character("t".into()),
        modified_key: Key::Character("t".into()),
        physical_key: key::Physical::Unidentified(key::NativeCode::Unidentified),
        location: Location::Standard,
        modifiers: Modifiers::CTRL | Modifiers::SHIFT,
        text: None,
        repeat: true,
    };
    assert_eq!(shortcut(&event), None);
}

#[test]
fn every_view_state_builds() {
    let mut workspace = with_terminals(2, 2);
    drop(workspace.view(TerminalTheme::default()));
    let pane = workspace.tiling.focus();
    send(&mut workspace, Message::NewTab(pane));
    drop(workspace.view(TerminalTheme::default()));
    drop(workspace.subscription());
    let id = workspace.active_tab().map(Tab::id).expect("tab");
    send(&mut workspace, Message::TabPressed(pane, id));
    send(&mut workspace, Message::DragMoved(Point::new(0.0, 0.0)));
    send(&mut workspace, Message::DragMoved(Point::new(80.0, 0.0)));
    drop(workspace.view(TerminalTheme::default()));
    drop(workspace.subscription());
}

#[test]
fn shutting_down_drops_every_tab_but_keeps_the_saved_layout() {
    let dir = tempfile::tempdir().expect("tempdir");
    let mut workspace = empty();
    workspace.load_persisted(dir.path());
    open(&mut workspace, "a");
    open(&mut workspace, "b");
    let tracker = workspace.live_tracker().clone();
    workspace.take_events();

    workspace.shut_down();
    open(&mut workspace, "after");

    assert_eq!(closed(&workspace.take_events()), 2);
    assert_eq!(tracker.live(), 1, "only the tab opened afterwards lives");
    let saved = WorkspaceStore::open(dir.path())
        .expect("store")
        .load()
        .layout;
    assert_eq!(
        saved.map(|l| l.tab_count()),
        Some(2),
        "the layout before the shutdown is still offered next launch"
    );
}

#[test]
fn workspaces_sharing_a_tracker_count_a_moved_tab_once() {
    let tracker = LiveTracker::default();
    let mut first = Workspace::empty(policy(), tracker.clone());
    let mut second = Workspace::empty(policy(), tracker.clone());
    let id = open(&mut first, "moving");

    let detached = first.detach_tab(id).expect("detached");
    second.attach_tab(detached);

    assert_eq!(tracker.live(), 1);
    assert!(second.contains_tab(id) && !first.contains_tab(id));
    drop(second);
    assert_eq!(tracker.live(), 0);
}

#[test]
fn a_focused_panel_takes_keyboard_focus_from_the_active_terminal() {
    let mut workspace = with_terminals(1, 2);
    let active = |workspace: &Workspace| {
        workspace
            .active_tab()
            .and_then(|tab| tab.content().terminal())
            .is_some_and(Terminal::is_focused)
    };
    assert!(active(&workspace));

    workspace.set_keyboard_focus(false);
    assert!(!active(&workspace));
    assert!(
        workspace
            .tabs()
            .filter_map(|tab| tab.content().terminal())
            .all(|terminal| !terminal.is_focused()),
        "no terminal takes keys while a panel has focus"
    );
    send(&mut workspace, Message::Action(Action::NextTab));
    assert!(!active(&workspace), "layout changes do not give it back");

    workspace.set_keyboard_focus(true);
    assert!(active(&workspace));
}

#[test]
fn subscription_messages_name_their_window_except_the_drag_release() {
    let window = window::Id::unique();
    let status = event::Status::Ignored;
    let press = press(
        Key::Character("t".into()),
        Modifiers::CTRL | Modifiers::SHIFT,
    );

    let shortcut = key_event(iced::Event::Keyboard(press), status, window);
    assert!(matches!(
        shortcut,
        Some((Some(w), Message::Action(Action::NewTab))) if w == window
    ));
    let left = drag_event(iced::Event::Mouse(mouse::Event::CursorLeft), status, window);
    assert!(matches!(left, Some((Some(w), Message::DragCursorLeft(_))) if w == window));
    let release = drag_event(
        iced::Event::Mouse(mouse::Event::ButtonReleased(mouse::Button::Left)),
        status,
        window,
    );
    assert!(matches!(release, Some((None, Message::DragReleased))));
}

#[test]
fn clicks_into_the_workspace_claim_the_keyboard() {
    let workspace = empty();
    let pane = workspace.tiling.focus();
    assert!(Message::Focus(pane).claims_keyboard());
    assert!(Message::TabPressed(pane, TabId::test(1)).claims_keyboard());
    assert!(!Message::PersistTick.claims_keyboard());
    assert!(!Message::Action(Action::NextTab).claims_keyboard());
}

use std::sync::{Arc, Mutex};

use super::test_support::{close_tab_chord, deliver, enter, ime_commit, typed_x};
use crate::dialogs;
use crate::dialogs::keys::harness::Ui;
use crate::widgets::terminal::InputSink;

/// Records what a terminal would write to its session.
#[derive(Clone, Default)]
struct Sent(Arc<Mutex<Vec<u8>>>);

impl Sent {
    fn bytes(&self) -> Vec<u8> {
        self.0.lock().expect("recorder").clone()
    }
}

impl InputSink for Sent {
    fn send(&mut self, bytes: &[u8]) {
        self.0.lock().expect("recorder").extend_from_slice(bytes);
    }
}

fn active_terminal_focused(workspace: &Workspace) -> bool {
    workspace
        .active_tab()
        .and_then(|tab| tab.content().terminal())
        .is_some_and(Terminal::is_focused)
}

/// Draws `workspace` (under a dialog that has no focused field when `modal`), sends
/// `events` to it and hands every message it published back to it, as iced would.
fn type_into(workspace: &mut Workspace, modal: bool, events: &[iced::Event]) {
    let messages = published(workspace, modal, events);
    for message in messages {
        send(workspace, message);
    }
}

fn published(workspace: &Workspace, modal: bool, events: &[iced::Event]) -> Vec<Message> {
    let view = workspace.view(TerminalTheme::default());
    let view = if modal {
        dialogs::modal(view, text("Trust this host key?").into())
    } else {
        view
    };
    Ui::new(view).send(events, None)
}

#[test]
fn keys_and_ime_typed_under_a_modal_never_reach_the_session() {
    let mut workspace = with_terminals(1, 1);
    let tab = workspace.active_tab().map(Tab::id).expect("tab");
    let sent = Sent::default();
    workspace
        .terminal_mut(tab)
        .expect("terminal")
        .set_input_sink(Box::new(sent.clone()));
    // Typed just before the dialog appears, handled just after it: still in flight.
    let in_flight = published(&workspace, false, &[typed_x()]);
    assert!(
        in_flight.iter().any(|message| matches!(
            message,
            Message::Terminal(message) if message.carries_user_input()
        )),
        "the harness reaches the terminal"
    );

    workspace.set_modal(true);
    assert!(!workspace.has_keyboard_focus());
    assert!(!active_terminal_focused(&workspace));
    type_into(&mut workspace, true, &[typed_x(), enter(), ime_commit("x")]);
    for message in in_flight {
        send(&mut workspace, message);
    }
    assert_eq!(
        sent.bytes(),
        b"",
        "nothing typed under the dialog reached the session"
    );

    workspace.set_modal(false);
    assert!(
        active_terminal_focused(&workspace),
        "the terminal has the keyboard back without a click"
    );
    type_into(&mut workspace, false, &[typed_x(), ime_commit("y")]);
    assert_eq!(sent.bytes(), b"xy");
}

fn typed_with_connection(connection: ConnState, keys: &[iced::Event]) -> (Vec<Event>, Vec<u8>) {
    let mut workspace = with_terminals(1, 1);
    let tab = workspace.active_tab().map(Tab::id).expect("tab");
    let sent = Sent::default();
    workspace
        .terminal_mut(tab)
        .expect("terminal")
        .set_input_sink(Box::new(sent.clone()));
    workspace.set_tab_signals(|_| TabSignal {
        connection,
        prompting: false,
    });
    type_into(&mut workspace, false, keys);
    (workspace.take_events(), sent.bytes())
}

#[test]
fn enter_in_a_disconnected_terminal_asks_to_reconnect_and_is_not_sent() {
    let (events, sent) = typed_with_connection(ConnState::Down, &[enter()]);
    assert!(
        matches!(events.as_slice(), [Event::ReconnectRequested { .. }]),
        "{events:?}"
    );
    assert_eq!(
        sent, b"",
        "the Enter never reaches the dead session's queue"
    );
}

#[test]
fn other_keys_in_a_disconnected_terminal_are_not_a_reconnect() {
    let (events, _) = typed_with_connection(ConnState::Down, &[typed_x()]);
    assert!(events.is_empty(), "{events:?}");
}

#[test]
fn enter_in_a_live_or_connecting_terminal_reaches_the_host() {
    for connection in [ConnState::Live, ConnState::Connecting, ConnState::Unknown] {
        let (events, sent) = typed_with_connection(connection, &[enter()]);
        assert!(events.is_empty(), "{connection:?}: {events:?}");
        assert_eq!(sent, b"\r", "{connection:?}");
    }
}

#[test]
fn a_paste_into_a_disconnected_terminal_is_not_a_reconnect() {
    let mut workspace = with_terminals(1, 1);
    let tab = workspace.active_tab().map(Tab::id).expect("tab");
    workspace.set_tab_signals(|_| TabSignal {
        connection: ConnState::Down,
        prompting: false,
    });
    workspace
        .terminal_mut(tab)
        .expect("terminal")
        .paste("one\r");
    assert!(workspace.take_events().is_empty());
}

#[test]
fn a_paste_in_any_tab_pauses_under_a_modal_and_resumes_after_it() {
    let mut workspace = with_terminals(1, 2);
    let tabs: Vec<TabId> = workspace.tabs().map(Tab::id).collect();
    let sent: Vec<Sent> = tabs.iter().map(|_| Sent::default()).collect();
    for (tab, sent) in tabs.iter().zip(&sent) {
        let terminal = workspace.terminal_mut(*tab).expect("terminal");
        terminal.set_input_sink(Box::new(sent.clone()));
    }
    workspace.set_modal(true);

    for tab in &tabs {
        workspace
            .terminal_mut(*tab)
            .expect("terminal")
            .paste("pasted");
    }
    assert!(
        sent.iter().all(|sent| sent.bytes().is_empty()),
        "neither the shown nor the background tab typed behind the dialog"
    );

    workspace.set_modal(false);
    assert!(sent.iter().all(|sent| sent.bytes() == b"pasted"));
}

#[test]
fn shortcuts_and_the_prompt_escape_are_not_listened_for_under_a_modal() {
    let mut workspace = with_terminals(1, 2);
    let window = window::Id::unique();
    let escape = iced::Event::Keyboard(press(Key::Named(Named::Escape), Modifiers::empty()));
    let pane = workspace.focused_pane();
    let heard = |workspace: &Workspace| {
        deliver(
            workspace.subscription(),
            window,
            &[close_tab_chord(), escape.clone()],
        )
        .len()
    };
    assert_eq!(
        heard(&workspace),
        1,
        "only Ctrl+Shift+W without a drag or a prompt"
    );
    let _ = workspace.update(Message::NewTab(pane));
    assert_eq!(heard(&workspace), 2, "Ctrl+Shift+W and the prompt's Escape");

    workspace.set_modal(true);
    assert_eq!(heard(&workspace), 0);
    // A shortcut that was already on its way does nothing either.
    send(&mut workspace, Message::Action(Action::CloseTab));
    assert_eq!(workspace.tabs().count(), 2);
    send(&mut workspace, Message::Action(Action::NewTab));
    assert_eq!(workspace.tabs().count(), 2);

    workspace.set_modal(false);
    assert_eq!(heard(&workspace), 2);
    send(&mut workspace, Message::Action(Action::CloseTab));
    assert_eq!(workspace.tabs().count(), 1);
}

#[test]
fn closing_the_modal_leaves_the_keyboard_with_a_focused_panel() {
    let mut workspace = with_terminals(2, 1);
    let focused_tile = workspace.focused_pane();
    workspace.set_keyboard_focus(false);
    workspace.set_modal(true);
    workspace.set_modal(false);
    assert!(!workspace.has_keyboard_focus(), "the panel still has it");
    assert!(!active_terminal_focused(&workspace));

    workspace.set_keyboard_focus(true);
    assert!(active_terminal_focused(&workspace));
    assert_eq!(workspace.focused_pane(), focused_tile, "the same tile");
}

#[test]
fn a_remote_display_gives_up_the_keyboard_under_a_modal() {
    let mut workspace = empty();
    let tab = workspace.open_content(
        "desk",
        None,
        Content::RemoteDisplay(Box::new(RemoteDisplay::blank())),
    );
    let has_keyboard = |workspace: &mut Workspace| {
        workspace
            .display_mut(tab)
            .is_some_and(|display| display.has_keyboard())
    };
    let click = workspace
        .display_mut(tab)
        .map(|display| display.click_message())
        .expect("display");
    send(&mut workspace, Message::RemoteDisplay(click.clone()));
    assert!(has_keyboard(&mut workspace));

    workspace.set_modal(true);
    assert!(!has_keyboard(&mut workspace));
    send(&mut workspace, Message::RemoteDisplay(click));
    assert!(
        !has_keyboard(&mut workspace),
        "a click that reaches it under the dialog does not take the keyboard"
    );
}

/// A display tab with a counting chrome in the left tile and a terminal tile to its right
/// (focused). Returns the workspace, the display tab, the display's tile and the
/// terminal's tile.
fn display_beside_terminal() -> (
    Workspace,
    TabId,
    Pane,
    Pane,
    std::rc::Rc<std::cell::Cell<u32>>,
) {
    let mut workspace = empty();
    let tab = workspace.open_content(
        "desk",
        None,
        Content::RemoteDisplay(Box::new(RemoteDisplay::blank())),
    );
    let gained = std::rc::Rc::new(std::cell::Cell::new(0));
    assert!(workspace.attach_chrome(
        tab,
        Box::new(CountingChrome {
            updates: std::rc::Rc::default(),
            gained: gained.clone(),
        })
    ));
    let display_pane = workspace.tiling.focus();
    send(&mut workspace, Message::Split(display_pane, Axis::Vertical));
    let terminal_pane = workspace.tiling.focus();
    assert_ne!(display_pane, terminal_pane);
    workspace.open_new_terminal(terminal_pane);
    (workspace, tab, display_pane, terminal_pane, gained)
}

fn display_holds_keyboard(workspace: &mut Workspace, tab: TabId) -> bool {
    workspace
        .display_mut(tab)
        .is_some_and(|display| display.has_keyboard())
}

/// Ctrl+Shift+K as the subscription turns it into messages (every window's listeners).
fn claim_chord_messages(workspace: &Workspace) -> Vec<Message> {
    let chord = test_support::key_press(
        Key::Character("k".into()),
        Modifiers::CTRL | Modifiers::SHIFT,
        None,
    );
    deliver(workspace.subscription(), window::Id::unique(), &[chord])
        .into_iter()
        .map(|(_, message)| message)
        .collect()
}

fn input_event(tab: TabId, scancode: transitus_display::Scancode, pressed: bool) -> Event {
    Event::RemoteDisplay {
        tab,
        event: remote_display::Event::Input(vec![transitus_display::RemoteInputEvent::Key(
            transitus_display::KeyEvent {
                scancode: Some(scancode),
                text: None,
                altgraph: false,
                pressed,
            },
        )]),
    }
}

/// A keyboard-only user moves to the display tile, takes the keyboard with the chord the
/// real subscription listens for, types, and gives it back with the same chord. Nothing is
/// sent before the claim, the chrome hears of it once and everything held is released.
#[test]
fn ctrl_shift_k_takes_the_keyboard_for_the_focused_display_and_gives_it_back() {
    use transitus_display::{LocalInput, Scancode};

    let (mut workspace, tab, display_pane, _terminal, gained) = display_beside_terminal();
    send(&mut workspace, Message::Focus(display_pane));
    assert!(
        !display_holds_keyboard(&mut workspace, tab),
        "focus alone is not the keyboard"
    );
    let key = |workspace: &mut Workspace, scancode| {
        let display = workspace.display_mut(tab).expect("display");
        Message::RemoteDisplay(display.input_message(LocalInput::KeyPressed {
            scancode: Some(scancode),
            text: None,
            altgraph: false,
            repeat: false,
        }))
    };
    let early = key(&mut workspace, Scancode::ALT_LEFT);
    send(&mut workspace, early);
    assert_eq!(
        workspace.take_events(),
        [],
        "no keys are sent before the claim"
    );

    // The chord is heard, and claims the keyboard.
    let heard = claim_chord_messages(&workspace);
    assert!(matches!(
        heard[..],
        [Message::Action(Action::DisplayKeyboard)]
    ));
    assert!(
        heard[0].claims_keyboard(),
        "it takes the keyboard from a panel too"
    );
    for message in heard {
        send(&mut workspace, message);
    }
    assert!(display_holds_keyboard(&mut workspace, tab));
    assert_eq!(
        gained.get(),
        1,
        "the chrome hears of the claim like of a click"
    );
    assert_eq!(
        workspace.take_events(),
        [Event::KeyboardGained { tab }],
        "the host hears the claim, but the chord's own modifiers are not sent"
    );

    // Modifiers re-sync as they do after a click: the next report presses what is held.
    let shift = {
        let display = workspace.display_mut(tab).expect("display");
        Message::RemoteDisplay(display.input_message(LocalInput::Modifiers(
            transitus_display::Modifiers {
                shift: true,
                ..Default::default()
            },
        )))
    };
    send(&mut workspace, shift);
    assert_eq!(
        workspace.take_events(),
        [input_event(tab, Scancode::SHIFT_LEFT, true)]
    );

    // The same chord gives it back and lets go of what the remote side holds.
    for message in claim_chord_messages(&workspace) {
        send(&mut workspace, message);
    }
    assert!(!display_holds_keyboard(&mut workspace, tab));
    assert_eq!(
        workspace.take_events(),
        [input_event(tab, Scancode::SHIFT_LEFT, false)]
    );
    assert_eq!(gained.get(), 1);

    // And it can be taken again.
    for message in claim_chord_messages(&workspace) {
        send(&mut workspace, message);
    }
    assert!(display_holds_keyboard(&mut workspace, tab));
    assert_eq!(gained.get(), 2);
}

/// The other ways out keep working with a claimed display: moving to another tile releases
/// it like a click elsewhere, and a focused panel (F6) takes the keyboard from it.
#[test]
fn a_claimed_display_releases_by_tile_focus_change_and_panel_focus() {
    use transitus_display::{LocalInput, Scancode};

    let (mut workspace, tab, display_pane, terminal_pane, _) = display_beside_terminal();
    send(&mut workspace, Message::Focus(display_pane));
    send(&mut workspace, Message::Action(Action::DisplayKeyboard));
    assert!(display_holds_keyboard(&mut workspace, tab));
    let ctrl = {
        let display = workspace.display_mut(tab).expect("display");
        Message::RemoteDisplay(display.input_message(LocalInput::KeyPressed {
            scancode: Some(Scancode::CONTROL_LEFT),
            text: None,
            altgraph: false,
            repeat: false,
        }))
    };
    send(&mut workspace, ctrl);
    workspace.take_events();

    send(&mut workspace, Message::Focus(terminal_pane));
    assert!(!display_holds_keyboard(&mut workspace, tab));
    assert_eq!(
        workspace.take_events(),
        [input_event(tab, Scancode::CONTROL_LEFT, false)],
        "a tile change lets go of the held key"
    );

    // Claim again, then a panel takes the keyboard (F6).
    send(&mut workspace, Message::Focus(display_pane));
    send(&mut workspace, Message::Action(Action::DisplayKeyboard));
    assert!(display_holds_keyboard(&mut workspace, tab));
    workspace.set_keyboard_focus(false);
    assert!(!display_holds_keyboard(&mut workspace, tab));
}

/// The window's focus return never reached the display (it was not drawn then), so it still
/// believes the window inactive; the claim chord is typed into the active window and repairs it.
#[test]
fn the_claim_chord_recovers_a_display_whose_window_focus_return_was_missed() {
    let (mut workspace, tab, display_pane, _, _) = display_beside_terminal();
    send(&mut workspace, Message::Focus(display_pane));
    send(&mut workspace, Message::Action(Action::DisplayKeyboard));
    assert!(display_holds_keyboard(&mut workspace, tab));

    let lost = workspace
        .display_mut(tab)
        .expect("display")
        .window_focus_message(false);
    send(&mut workspace, Message::RemoteDisplay(lost));
    assert!(!display_holds_keyboard(&mut workspace, tab));

    send(&mut workspace, Message::Action(Action::DisplayKeyboard));
    assert!(display_holds_keyboard(&mut workspace, tab));
}

#[test]
fn a_claim_on_a_suspended_display_logs_why_it_was_refused() {
    crate::session_lock::tests::Capture::global();
    let (mut workspace, tab, display_pane, _, _) = display_beside_terminal();
    send(&mut workspace, Message::Focus(display_pane));
    workspace
        .display_mut(tab)
        .expect("display")
        .set_suspended(true);

    send(&mut workspace, Message::Action(Action::DisplayKeyboard));

    assert!(!display_holds_keyboard(&mut workspace, tab));
    let logged = crate::session_lock::tests::Capture::global().logged();
    let refused: Vec<&str> = logged
        .lines()
        .filter(|line| {
            line.contains("display keyboard claim refused") && line.contains(&format!("{tab:?}"))
        })
        .collect();
    assert_eq!(refused.len(), 1, "{refused:?}");
    assert!(refused[0].contains("suspended: true"), "{}", refused[0]);
}

/// From a focused panel the chord hands the keyboard to the display (the host moves the
/// panel focus on `claims_keyboard`); on a terminal tile or under a dialog it does nothing.
#[test]
fn the_claim_chord_works_from_a_panel_and_does_nothing_on_a_terminal_or_under_a_modal() {
    let (mut workspace, tab, display_pane, terminal_pane, gained) = display_beside_terminal();
    send(&mut workspace, Message::Focus(display_pane));
    workspace.set_keyboard_focus(false);
    assert!(!workspace.has_keyboard_focus());
    send(&mut workspace, Message::Action(Action::DisplayKeyboard));
    assert!(workspace.has_keyboard_focus());
    assert!(display_holds_keyboard(&mut workspace, tab));
    assert_eq!(gained.get(), 1);

    // The chord again gives it back.
    send(&mut workspace, Message::Action(Action::DisplayKeyboard));
    assert!(!display_holds_keyboard(&mut workspace, tab));

    // A modal dialog owns the keyboard: the chord is dropped.
    workspace.set_modal(true);
    send(&mut workspace, Message::Action(Action::DisplayKeyboard));
    assert!(!display_holds_keyboard(&mut workspace, tab));
    assert_eq!(gained.get(), 1);
    workspace.set_modal(false);

    // A terminal tile: nothing to claim, nothing happens.
    send(&mut workspace, Message::Focus(terminal_pane));
    send(&mut workspace, Message::Action(Action::DisplayKeyboard));
    assert!(!display_holds_keyboard(&mut workspace, tab));
    assert!(active_terminal_focused(&workspace));
    assert_eq!(
        workspace.take_events(),
        [Event::KeyboardGained { tab }],
        "only the one claim above was reported"
    );
}

fn script_hold(elapsed: Duration) -> ScriptHold {
    ScriptHold {
        run: 1,
        script: "deploy.lua".to_owned(),
        fraction: None,
        message: None,
        elapsed,
        frame: 0,
        still: false,
        cancelling: false,
    }
}

fn input_locked(workspace: &mut Workspace, tab: TabId) -> bool {
    workspace
        .terminal_mut(tab)
        .is_some_and(|terminal| terminal.input_locked())
}

/// Keys typed just before the hold starts are handled after it; keys typed during it never
/// reach the widget's sink either, and the Enter of a down session reconnects nothing.
#[test]
fn a_held_terminal_takes_no_input_and_gets_the_keyboard_back_when_let_go() {
    let mut workspace = with_terminals(1, 1);
    let tab = workspace.active_tab().map(Tab::id).expect("tab");
    let sent = Sent::default();
    workspace
        .terminal_mut(tab)
        .expect("terminal")
        .set_input_sink(Box::new(sent.clone()));
    workspace.set_tab_signals(|_| TabSignal {
        connection: ConnState::Down,
        prompting: false,
    });
    let in_flight = published(&workspace, false, &[enter(), typed_x(), ime_commit("x")]);
    assert!(!in_flight.is_empty(), "the harness reaches the terminal");

    let held = |id: TabId| (id == tab).then(|| script_hold(Duration::ZERO));
    assert!(workspace.set_tab_holds(held));
    assert!(!active_terminal_focused(&workspace));
    assert!(input_locked(&mut workspace, tab));
    for message in in_flight {
        send(&mut workspace, message);
    }
    type_into(
        &mut workspace,
        false,
        &[typed_x(), enter(), ime_commit("y")],
    );
    assert_eq!(
        sent.bytes(),
        b"",
        "nothing the user typed reached the session"
    );
    let events = workspace.take_events();
    assert!(
        !events
            .iter()
            .any(|event| matches!(event, Event::ReconnectRequested { .. })),
        "{events:?}"
    );

    // The hold's data follows every update; the lock only a change of the held tabs.
    let later = |id: TabId| (id == tab).then(|| script_hold(Duration::from_secs(5)));
    assert!(!workspace.set_tab_holds(later));
    assert_eq!(
        workspace
            .active_tab()
            .and_then(Tab::hold)
            .map(|hold| hold.elapsed),
        Some(Duration::from_secs(5))
    );

    assert!(workspace.set_tab_holds(|_| None));
    assert!(!input_locked(&mut workspace, tab));
    assert!(
        active_terminal_focused(&workspace),
        "the keyboard comes back without a click"
    );
    workspace.set_tab_signals(|_| TabSignal::default());
    type_into(&mut workspace, false, &[typed_x()]);
    assert_eq!(sent.bytes(), b"x");
}

#[test]
fn a_hold_on_a_background_tab_leaves_the_active_tab_and_its_keyboard() {
    let mut workspace = with_terminals(1, 2);
    let active = workspace.active_tab().map(Tab::id).expect("tab");
    let background = workspace
        .tabs()
        .map(Tab::id)
        .find(|id| *id != active)
        .expect("a second tab");

    assert!(workspace.set_tab_holds(|id| (id == background).then(|| script_hold(Duration::ZERO))));

    assert_eq!(workspace.active_tab().map(Tab::id), Some(active));
    assert!(active_terminal_focused(&workspace));
    assert!(input_locked(&mut workspace, background));
    assert!(!input_locked(&mut workspace, active));
}

#[test]
fn a_held_display_is_suspended_releases_its_keys_once_and_resumes_after() {
    use transitus_display::{LocalInput, Scancode};

    let (mut workspace, tab, display_pane, _, _) = display_beside_terminal();
    send(&mut workspace, Message::Focus(display_pane));
    send(&mut workspace, Message::Action(Action::DisplayKeyboard));
    let display = workspace.display_mut(tab).expect("display");
    let press = display.input_message(LocalInput::KeyPressed {
        scancode: Some(Scancode::ALT_LEFT),
        text: None,
        altgraph: false,
        repeat: false,
    });
    send(&mut workspace, Message::RemoteDisplay(press));
    workspace.take_events();

    let held = |id: TabId| (id == tab).then(|| script_hold(Duration::ZERO));
    assert!(workspace.set_tab_holds(held));
    let events = workspace.take_events();
    assert!(
        matches!(
            events.as_slice(),
            [Event::RemoteDisplay { tab: released, event: remote_display::Event::Input(_) }]
                if *released == tab
        ),
        "the held key is let go once: {events:?}"
    );
    assert!(!display_holds_keyboard(&mut workspace, tab));
    assert!(!workspace.set_tab_holds(held));
    assert_eq!(
        workspace.take_events(),
        [],
        "an unchanged hold settles nothing"
    );

    send(&mut workspace, Message::Action(Action::DisplayKeyboard));
    assert!(
        !display_holds_keyboard(&mut workspace, tab),
        "the claim is refused"
    );

    assert!(workspace.set_tab_holds(|_| None));
    assert!(
        !workspace
            .display_mut(tab)
            .expect("display")
            .keyboard_state()
            .suspended
    );
    assert!(
        !display_holds_keyboard(&mut workspace, tab),
        "not claimed back"
    );
    send(&mut workspace, Message::Action(Action::DisplayKeyboard));
    assert!(display_holds_keyboard(&mut workspace, tab));
}

#[test]
fn a_display_suspended_by_something_else_stays_so_after_a_hold() {
    let (mut workspace, tab, _, _, _) = display_beside_terminal();
    let _ = workspace
        .display_mut(tab)
        .expect("display")
        .set_suspended(true);

    assert!(workspace.set_tab_holds(|id| (id == tab).then(|| script_hold(Duration::ZERO))));
    assert!(workspace.set_tab_holds(|_| None));

    assert!(
        workspace
            .display_mut(tab)
            .expect("display")
            .keyboard_state()
            .suspended
    );
}

/// Points all over the body of a lone tile: on the card, on the scrim around it, near the
/// corners.
const BODY_POINTS: [Point; 4] = [
    Point::new(450.0, 380.0),
    Point::new(30.0, 120.0),
    Point::new(860.0, 660.0),
    Point::new(450.0, 640.0),
];

#[test]
fn a_held_tile_shows_the_card_and_no_press_in_its_body_reaches_the_terminal() {
    use crate::panels::focus_probe::Probe;
    use crate::widgets::annotated::probe::collect;

    let mut workspace = with_terminals(1, 1);
    let tab = workspace.active_tab().map(Tab::id).expect("tab");
    workspace.set_keyboard_focus(false);
    let hold = script_hold(Duration::from_secs(3));
    workspace.set_tab_holds(|id| (id == tab).then(|| hold.clone()));
    assert_eq!(
        collect::<ScriptHold, Message>(workspace.view(TerminalTheme::default())),
        [hold]
    );

    let mut probe = Probe::new(workspace.view(TerminalTheme::default()));
    for at in BODY_POINTS {
        assert_eq!(
            probe.interaction_at(at),
            mouse::Interaction::Idle,
            "{at:?}: the scrim covers the body"
        );
        let messages = probe.send_at(
            &[
                button_press(mouse::Button::Left),
                iced::Event::Mouse(mouse::Event::ButtonReleased(mouse::Button::Left)),
            ],
            at,
        );
        assert!(
            !messages
                .iter()
                .any(|message| matches!(message, Message::Terminal(_))),
            "{at:?}: {messages:?}"
        );
    }
}

#[test]
fn cancel_on_the_card_is_reached_by_tab_never_focused_alone_and_reports_the_tab() {
    use crate::panels::focus_probe::{Probe, named};

    let mut workspace = with_terminals(1, 1);
    let tab = workspace.active_tab().map(Tab::id).expect("tab");
    workspace.set_tab_holds(|id| (id == tab).then(|| script_hold(Duration::ZERO)));
    let cancel = named(tiling::cancel_id(tab));

    let mut probe = Probe::new(workspace.view(TerminalTheme::default()));
    assert_eq!(probe.focused(), None, "the card takes no focus on its own");
    let mut visited = Vec::new();
    for _ in 0..probe.focusable_count() {
        probe.apply(iced::widget::operation::focus_next::<()>());
        visited.push(probe.focused());
        if visited.last() == Some(&Some(cancel.clone())) {
            break;
        }
    }
    assert_eq!(
        visited.last(),
        Some(&Some(cancel.clone())),
        "Tab reaches Cancel script: {visited:?}"
    );
    let pressed = probe.tap(Named::Enter);
    assert!(
        matches!(pressed.as_slice(), [Message::CancelHold(id)] if *id == tab),
        "{pressed:?}"
    );
    drop(probe);
    for message in pressed {
        send(&mut workspace, message);
    }
    assert_eq!(workspace.take_events(), [Event::CancelHold { tab }]);
}

/// The claim chord reaches a display in a tile that is not the focused one: it focuses the tile
/// and takes the keyboard, and a second press gives it back.
#[test]
fn the_claim_chord_toggles_the_keyboard_of_a_display_in_another_tile() {
    let (mut workspace, tab, display_pane, terminal_pane, gained) = display_beside_terminal();
    assert_eq!(workspace.focused_pane(), terminal_pane);

    let _ = workspace.toggle_keyboard_of(tab);
    assert!(display_holds_keyboard(&mut workspace, tab));
    assert_eq!(workspace.focused_pane(), display_pane);
    assert_eq!(gained.get(), 1, "the chrome hears of it like of a click");

    let _ = workspace.toggle_keyboard_of(tab);
    assert!(!display_holds_keyboard(&mut workspace, tab));
    assert_eq!(gained.get(), 1);

    let _ = workspace.toggle_keyboard_of(tab);
    assert!(display_holds_keyboard(&mut workspace, tab));
}

/// The pill asks for the state opposite to what it showed, so a press that finds the display
/// already in the wanted state changes nothing instead of flipping it.
#[test]
fn the_capture_pill_sets_the_keyboard_of_a_display_instead_of_flipping_it() {
    let (mut workspace, tab, _, _, gained) = display_beside_terminal();

    send(&mut workspace, Message::SetKeyboard(tab, false));
    assert!(
        !display_holds_keyboard(&mut workspace, tab),
        "nothing to release"
    );
    assert!(!Message::SetKeyboard(tab, false).claims_keyboard());

    assert!(Message::SetKeyboard(tab, true).claims_keyboard());
    send(&mut workspace, Message::SetKeyboard(tab, true));
    send(&mut workspace, Message::SetKeyboard(tab, true));
    assert!(
        display_holds_keyboard(&mut workspace, tab),
        "a second claim keeps it"
    );
    assert_eq!(gained.get(), 1);

    send(&mut workspace, Message::SetKeyboard(tab, false));
    send(&mut workspace, Message::SetKeyboard(tab, false));
    assert!(!display_holds_keyboard(&mut workspace, tab));
}

/// Three tabs of which the first `live` are connected and the others have ended.
fn three_with_live(live: usize) -> (Workspace, Vec<TabId>) {
    let mut workspace = empty();
    let tabs: Vec<TabId> = ["a", "b", "c"]
        .into_iter()
        .map(|title| open(&mut workspace, title))
        .collect();
    let connected = tabs[..live].to_vec();
    workspace.set_tab_signals(|id| TabSignal {
        connection: if connected.contains(&id) {
            ConnState::Live
        } else {
            ConnState::Down
        },
        prompting: false,
    });
    workspace.take_events();
    (workspace, tabs)
}

/// The one question the events hold, nothing having closed: what was asked and how many
/// sessions it names.
fn asked_live(workspace: &mut Workspace) -> (CloseRequest, usize) {
    match workspace.take_events().as_slice() {
        [
            Event::CloseConfirmRequested {
                request,
                held,
                live,
            },
        ] if held.is_empty() => (request.clone(), *live),
        other => panic!("expected one question, got {other:?}"),
    }
}

#[test]
fn closing_a_tile_with_two_live_tabs_asks_first() {
    let (mut workspace, _) = three_with_live(2);
    let pane = workspace.focused_pane();

    send(&mut workspace, Message::CloseTile(pane));

    assert_eq!(workspace.tabs().count(), 3);
    assert_eq!(asked_live(&mut workspace), (CloseRequest::Tile(pane), 2));
}

#[test]
fn restoring_over_two_live_tabs_asks_first() {
    let (mut workspace, tabs) = three_with_live(2);
    let layout = workspace.snapshot();
    workspace.offer_restore(layout);

    send(&mut workspace, Message::RestoreAccepted);

    assert_eq!(asked_live(&mut workspace), (CloseRequest::Restore, 2));
    assert!(
        workspace.has_restore_offer(),
        "the offer stays until answered"
    );
    assert!(workspace.contains_tab(tabs[0]));

    workspace.perform_close(CloseRequest::Restore);
    assert!(!workspace.has_restore_offer());
    assert!(!workspace.contains_tab(tabs[0]), "the layout replaced it");
}

#[test]
fn bulk_close_and_close_all_ask_for_two_live_tabs() {
    let (mut workspace, tabs) = three_with_live(2);
    send(
        &mut workspace,
        Message::TabAction(tabs[2], TabAction::CloseLeft),
    );
    assert_eq!(
        asked_live(&mut workspace),
        (CloseRequest::Tabs(vec![tabs[0], tabs[1]]), 2)
    );

    send(&mut workspace, Message::CloseAll);
    assert_eq!(asked_live(&mut workspace), (CloseRequest::All, 2));
    assert_eq!(workspace.tabs().count(), 3);
}

#[test]
fn one_live_tab_or_only_ended_tabs_close_at_once() {
    for live in [0, 1] {
        let (mut workspace, _) = three_with_live(live);

        send(&mut workspace, Message::CloseAll);

        assert_eq!(workspace.tabs().count(), 0, "{live}");
        assert_eq!(closed(&workspace.take_events()), 3, "{live}");
    }
}

#[test]
fn closing_a_single_live_tab_never_asks() {
    let (mut workspace, tabs) = three_with_live(3);

    send(&mut workspace, Message::CloseTab(tabs[0]));

    assert!(!workspace.contains_tab(tabs[0]));
    assert_eq!(closed(&workspace.take_events()), 1);
}

#[test]
fn with_the_setting_off_live_tabs_close_at_once_and_held_tabs_still_ask() {
    let (mut workspace, _) = three_with_live(3);
    workspace.set_confirm_live_close(false);
    send(&mut workspace, Message::CloseAll);
    assert_eq!(workspace.tabs().count(), 0);

    let (mut workspace, tabs) = three_with_live(3);
    workspace.set_confirm_live_close(false);
    workspace.set_tab_holds(|id| (id == tabs[0]).then(|| script_hold(Duration::ZERO)));
    workspace.take_events();
    send(&mut workspace, Message::CloseAll);
    assert_eq!(workspace.tabs().count(), 3);
    assert!(matches!(
        workspace.take_events().as_slice(),
        [Event::CloseConfirmRequested { live: 0, .. }]
    ));
}

#[test]
fn the_workspace_hands_the_ime_reset_to_the_tab_it_switches_to() {
    let policy = SharedEscapePolicy::new(EscapePolicy::default());
    let mut workspace = Workspace::new(policy.clone());
    let a = workspace.open_terminal("a", None, Terminal::interim(policy.clone()));
    let b = workspace.open_terminal("b", None, Terminal::interim(policy));
    let _ = workspace.update(Message::Action(Action::PreviousTab));
    let terminal = workspace.terminal_mut(a).expect("terminal a");
    assert!(terminal.is_focused());
    let message = terminal.preedit_message("\u{65e5}");
    let _ = workspace.update(Message::Terminal(message));

    let _ = workspace.update(Message::Action(Action::NextTab));
    let b = workspace.terminal_mut(b).expect("terminal b");
    assert!(b.is_focused());
    assert!(b.is_ime_reset_armed());
    let a = workspace.terminal_mut(a).expect("terminal a");
    assert!(!a.holds_composition());
}
