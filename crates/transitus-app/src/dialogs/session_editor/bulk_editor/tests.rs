use std::sync::atomic::Ordering;

use iced::advanced::widget::operation::text_input::TextInput;
use iced::advanced::widget::{Id, Operation};
use iced::keyboard::key::Named;
use iced::{Rectangle, Theme};
use transitus_core::model::{
    Folder, ProtocolConfig, RdpDriveShare, RdpShare, Session, TabTitleMode, Tags,
};
use transitus_core::storage::TypedStore;

use super::super::fields::Unchanged;
use super::super::form::{Edit, ErrorKind, FieldId};
use super::super::protocol_tabs::{
    DriveProblem, ProtocolEdit, ProtocolKind, RdpEdit, SshEdit, blank_config,
};
use super::super::sections::SectionId;
use super::super::ssh_forwarding::ForwardingEdit;
use super::super::store::test_support::{delete_session, folder, ssh_session, store_with};
use super::super::tab_title::TabTitleEdit;
use super::super::terminal::TerminalEdit;
use super::*;
use crate::child_window::ChildKind;
use crate::dialogs::keys::harness::Ui;
use crate::panels::focus_probe::Probe;
use crate::widgets::annotated::probe::collect;
use crate::widgets::list_editor::ListEdit;

/// What every drawn row of the General tab of SSH sessions is, in tree order: the General,
/// Connect through, Appearance and Terminal sections.
const SSH_GENERAL: [FieldId; 24] = [
    FieldId::Description,
    FieldId::Accent,
    FieldId::Folder,
    FieldId::ProtocolProfile,
    FieldId::Host,
    FieldId::Port,
    FieldId::Credential,
    FieldId::Jump,
    FieldId::TerminalColor,
    FieldId::TerminalHighlight,
    FieldId::TerminalFontFamily,
    FieldId::TerminalFontSize,
    FieldId::TerminalLineHeight,
    FieldId::TerminalLetterSpacing,
    FieldId::TerminalBoldIsBright,
    FieldId::TerminalBoldWeight,
    FieldId::TabTitle,
    FieldId::TerminalKeepalive,
    FieldId::TerminalKeyMapping,
    FieldId::SessionLogging,
    FieldId::TerminalCursorBlink,
    FieldId::TerminalScrollback,
    FieldId::TerminalTextBlink,
    FieldId::TerminalScriptsRead,
];

fn of_kind(kind: ProtocolKind, name: &str, folder: &Folder) -> Session {
    Session {
        protocol: blank_config(kind),
        ..ssh_session(name, folder.id, "h")
    }
}

fn stored(dir: &std::path::Path, id: SessionId) -> Session {
    TypedStore::<Session>::open(dir, 5)
        .expect("open")
        .load(id)
        .expect("load")
        .into_value()
}

/// An editor opened in a new window over `sessions`; its load is still to be answered.
fn opening(dir: &std::path::Path, sessions: &[Session]) -> (BulkEditors, window::Id, u64) {
    let mut editors = BulkEditors::default();
    editors.set_data_dir(dir);
    let window = window::Id::unique();
    let ids: Vec<SessionId> = sessions.iter().map(|session| session.id).collect();
    let _load = editors.open(window, &ids, Vec::new(), FieldPolicy::default(), None);
    let generation = editors.editors[&window].generation;
    (editors, window, generation)
}

fn ids_of(sessions: &[Session]) -> Vec<SessionId> {
    sessions.iter().map(|session| session.id).collect()
}

/// A bulk editor over `sessions`, saved in a store, with its data loaded.
fn opened(
    folders: &[Folder],
    sessions: &[Session],
) -> (tempfile::TempDir, BulkEditors, window::Id) {
    let (dir, store) = store_with(folders, sessions);
    let (mut editors, window, generation) = opening(dir.path(), sessions);
    let result = Arc::new(store.load_bulk(&ids_of(sessions), None));
    let _ = editors.update(window, Message::BulkLoaded { generation, result });
    // The rows under test are drawn only in an expanded section.
    let _ = editors.update(window, Message::ExpandAll);
    (dir, editors, window)
}

fn state(editors: &BulkEditors, window: window::Id) -> &BulkState {
    match &editors.editors[&window].state {
        State::Ready(state) => state,
        State::Loading | State::Failed(_) => panic!("the editor is not ready"),
    }
}

fn send(editors: &mut BulkEditors, window: window::Id, messages: Vec<Message>) {
    for message in messages {
        let _ = editors.update(window, message);
    }
}

fn unchanged(editors: &BulkEditors, window: window::Id) -> Vec<FieldId> {
    collect::<Unchanged, Message>(editors.view(window))
        .into_iter()
        .map(|Unchanged(field)| field)
        .collect()
}

/// The text of every text field: its value, or its placeholder while it is empty.
#[derive(Default)]
struct Inputs(Vec<String>);

impl Operation for Inputs {
    fn text_input(&mut self, _: Option<&Id>, _: Rectangle, state: &mut dyn TextInput) {
        self.0.push(state.text().to_owned());
    }

    fn traverse(&mut self, operate: &mut dyn FnMut(&mut dyn Operation)) {
        operate(self);
    }
}

fn inputs(view: Element<'_, Message, Theme, iced::Renderer>) -> Vec<String> {
    let mut shown = Inputs::default();
    Probe::new(view).operate(&mut shown);
    shown.0
}

/// Every text a view shows.
#[derive(Default)]
struct Texts(Vec<String>);

impl Operation for Texts {
    fn text(&mut self, _: Option<&Id>, _: Rectangle, text: &str) {
        self.0.push(text.to_owned());
    }

    fn traverse(&mut self, operate: &mut dyn FnMut(&mut dyn Operation)) {
        operate(self);
    }
}

fn texts(view: Element<'_, Message, Theme, iced::Renderer>) -> Vec<String> {
    let mut shown = Texts::default();
    Probe::new(view).operate(&mut shown);
    shown.0
}

fn two_ssh() -> (Folder, Vec<Session>) {
    let lab = folder("Lab", None);
    let sessions = vec![
        ssh_session("a", lab.id, "10.0.0.1"),
        ssh_session("b", lab.id, "10.0.0.2"),
    ];
    (lab, sessions)
}

#[test]
fn every_drawn_field_of_an_untouched_bulk_view_reads_unchanged() {
    let (lab, sessions) = two_ssh();
    let (_dir, editors, window) = opened(&[lab], &sessions);

    assert_eq!(unchanged(&editors, window), SSH_GENERAL);
    let mut shown = inputs(editors.view(window));
    assert_eq!(
        shown.remove(0),
        strings::EDITOR_SEARCH_PLACEHOLDER,
        "the empty search box above the tabs comes first"
    );
    assert_eq!(
        shown.len(),
        7,
        "the description, host, port, scrollback and the three typography numbers"
    );
    assert!(
        shown.iter().all(|text| text == strings::BULK_UNCHANGED),
        "{shown:?}"
    );
    assert!(!state(&editors, window).form().is_dirty());
}

#[test]
fn a_changed_field_shows_its_value_and_a_reset_that_makes_it_unchanged_again() {
    let (lab, sessions) = two_ssh();
    let (_dir, mut editors, window) = opened(&[lab], &sessions);
    let drawn = |editors: &BulkEditors| Ui::new(editors.view(window)).focusables().len();
    let before = drawn(&editors);

    send(
        &mut editors,
        window,
        vec![Message::Edit(Edit::Host("10.9.9.9".to_owned()))],
    );

    let changed: Vec<FieldId> = SSH_GENERAL
        .into_iter()
        .filter(|&field| field != FieldId::Host)
        .collect();
    assert_eq!(unchanged(&editors, window), changed);
    assert!(inputs(editors.view(window)).contains(&"10.9.9.9".to_owned()));
    assert_eq!(drawn(&editors), before + 1, "the reset button");
    assert!(state(&editors, window).form().is_dirty());

    send(&mut editors, window, vec![Message::Reset(FieldId::Host)]);

    assert_eq!(unchanged(&editors, window), SSH_GENERAL);
    assert!(!state(&editors, window).form().is_dirty());
    assert_eq!(drawn(&editors), before);
}

#[test]
fn the_blink_text_blink_and_scrollback_rows_are_touched_by_an_edit_and_reset_to_unchanged() {
    let (lab, sessions) = two_ssh();
    let (_dir, mut editors, window) = opened(&[lab], &sessions);

    send(
        &mut editors,
        window,
        vec![
            Message::Edit(Edit::Terminal(TerminalEdit::CursorBlink(Some(false)))),
            Message::Edit(Edit::Terminal(TerminalEdit::TextBlink(Some(false)))),
            Message::Edit(Edit::Terminal(TerminalEdit::Scrollback("5k".to_owned()))),
        ],
    );

    let rest: Vec<FieldId> = SSH_GENERAL
        .into_iter()
        .filter(|field| {
            ![
                FieldId::TerminalCursorBlink,
                FieldId::TerminalScrollback,
                FieldId::TerminalTextBlink,
            ]
            .contains(field)
        })
        .collect();
    assert_eq!(unchanged(&editors, window), rest);
    assert!(inputs(editors.view(window)).contains(&"5k".to_owned()));
    assert!(state(&editors, window).form().is_dirty());

    send(
        &mut editors,
        window,
        vec![Message::Reset(FieldId::TerminalScrollback)],
    );

    assert!(unchanged(&editors, window).contains(&FieldId::TerminalScrollback));
    assert!(!inputs(editors.view(window)).contains(&"5k".to_owned()));
}

#[test]
fn mixed_protocols_have_no_protocol_tab_and_draw_only_the_rows_all_of_them_have() {
    let lab = folder("Lab", None);
    let ssh = of_kind(ProtocolKind::Ssh, "a", &lab);
    let serial = of_kind(ProtocolKind::Serial, "b", &lab);
    let (_dir, editors, window) = opened(std::slice::from_ref(&lab), &[ssh, serial]);

    let tabs = state(&editors, window).tabs();

    assert_eq!(tabs, [Tab::General, Tab::Tags], "no protocol tab");
    assert_eq!(
        unchanged(&editors, window),
        [
            FieldId::Description,
            FieldId::Accent,
            FieldId::Folder,
            FieldId::Credential,
            FieldId::TerminalColor,
            FieldId::TerminalHighlight,
            FieldId::TerminalFontFamily,
            FieldId::TerminalFontSize,
            FieldId::TerminalLineHeight,
            FieldId::TerminalLetterSpacing,
            FieldId::TerminalBoldIsBright,
            FieldId::TerminalBoldWeight,
            FieldId::TabTitle,
            FieldId::TerminalKeepalive,
            FieldId::TerminalKeyMapping,
            FieldId::SessionLogging,
            FieldId::TerminalCursorBlink,
            FieldId::TerminalScrollback,
            FieldId::TerminalTextBlink,
            FieldId::TerminalScriptsRead,
        ],
        "no host, port or jump host (a serial line has none), and no name, notes or protocol"
    );
    assert!(texts(editors.view(window)).contains(&strings::BULK_PROTOCOL_NOTE.to_owned()));
}

#[test]
fn a_remote_desktop_in_the_selection_takes_the_terminal_rows_away() {
    let lab = folder("Lab", None);
    let ssh = of_kind(ProtocolKind::Ssh, "a", &lab);
    let rdp = of_kind(ProtocolKind::Rdp, "b", &lab);
    let (_dir, editors, window) = opened(std::slice::from_ref(&lab), &[ssh, rdp]);

    assert_eq!(
        unchanged(&editors, window),
        [
            FieldId::Description,
            FieldId::Accent,
            FieldId::Folder,
            FieldId::Host,
            FieldId::Port,
            FieldId::Credential,
            FieldId::Jump,
            FieldId::TabTitle,
        ]
    );
}

#[test]
fn a_selection_with_one_protocol_has_its_tab_and_the_tab_reads_unchanged_too() {
    let (lab, sessions) = two_ssh();
    let (_dir, mut editors, window) = opened(&[lab], &sessions);
    assert_eq!(
        state(&editors, window).tabs(),
        [Tab::General, Tab::Protocol(ProtocolKind::Ssh), Tab::Tags]
    );
    assert!(!texts(editors.view(window)).contains(&strings::BULK_PROTOCOL_NOTE.to_owned()));

    send(
        &mut editors,
        window,
        vec![Message::Tab(Tab::Protocol(ProtocolKind::Ssh))],
    );

    let fields = unchanged(&editors, window);
    for expected in [
        FieldId::SshAuthMethod,
        FieldId::SshAlgorithms,
        FieldId::SshPortKnock,
        FieldId::Forwarding,
        FieldId::AgentForwarding,
        FieldId::X11,
    ] {
        assert!(fields.contains(&expected), "{expected:?} in {fields:?}");
    }
    assert!(!fields.contains(&FieldId::Host), "the General tab's rows");
}

#[test]
fn a_selection_of_two_network_protocols_offers_the_host_and_port() {
    let lab = folder("Lab", None);
    let ssh = of_kind(ProtocolKind::Ssh, "a", &lab);
    let telnet = of_kind(ProtocolKind::Telnet, "b", &lab);
    let (_dir, editors, window) = opened(std::slice::from_ref(&lab), &[ssh, telnet]);

    let fields = unchanged(&editors, window);

    assert!(fields.contains(&FieldId::Host) && fields.contains(&FieldId::Port));
    assert_eq!(state(&editors, window).tabs(), [Tab::General, Tab::Tags]);
}

#[test]
fn a_boolean_is_a_three_way_box_that_starts_unchanged() {
    let (lab, sessions) = two_ssh();
    let (_dir, mut editors, window) = opened(&[lab], &sessions);
    send(
        &mut editors,
        window,
        vec![Message::Tab(Tab::Protocol(ProtocolKind::Ssh))],
    );
    let agent = |on| {
        Message::Edit(Edit::Protocol(ProtocolEdit::Ssh(SshEdit::Forwarding(
            ForwardingEdit::Agent(on),
        ))))
    };

    send(&mut editors, window, vec![agent(true)]);
    assert!(!unchanged(&editors, window).contains(&FieldId::AgentForwarding));

    send(
        &mut editors,
        window,
        vec![Message::Reset(FieldId::AgentForwarding)],
    );
    assert!(unchanged(&editors, window).contains(&FieldId::AgentForwarding));
    assert!(!state(&editors, window).form().is_dirty());
}

#[test]
fn the_script_read_choice_is_a_three_way_box_without_a_reset_to_inherited() {
    let (lab, sessions) = two_ssh();
    let (_dir, mut editors, window) = opened(&[lab], &sessions);
    let field = FieldId::TerminalScriptsRead;
    assert!(unchanged(&editors, window).contains(&field));
    assert!(texts(editors.view(window)).contains(&strings::EDITOR_LABEL_SCRIPTS_READ.to_owned()));

    send(
        &mut editors,
        window,
        vec![Message::Edit(Edit::Terminal(TerminalEdit::ScriptsMayRead(
            false,
        )))],
    );
    let pressed: Vec<Message> = Probe::new(editors.view(window))
        .activate_each(Named::Space)
        .into_iter()
        .flatten()
        .collect();
    let resets_to_inherited = |of: FieldId| {
        pressed.iter().any(
            |message| matches!(message, Message::Edit(edit) if edit.inherited_field() == Some(of)),
        )
    };

    assert!(!unchanged(&editors, window).contains(&field));
    assert!(
        resets_to_inherited(FieldId::TerminalCursorBlink),
        "the unit rows offer a reset to inherited"
    );
    assert!(!resets_to_inherited(field), "{pressed:?}");
    assert!(
        pressed
            .iter()
            .any(|message| matches!(message, Message::Reset(f) if *f == field)),
        "leave unchanged is offered"
    );
}

#[test]
fn escape_closes_at_once_until_a_field_is_changed_and_then_asks() {
    let (lab, sessions) = two_ssh();
    let (_dir, mut editors, window) = opened(&[lab], &sessions);

    let pressed = Ui::new(editors.view(window)).tap(Named::Escape);
    assert!(matches!(pressed[..], [Message::Cancel]), "{pressed:?}");
    let untouched = editors.update(window, Message::Cancel);
    assert!(untouched.closed, "nothing to lose");

    let (lab, sessions) = two_ssh();
    let (_dir, mut editors, window) = opened(&[lab], &sessions);
    send(
        &mut editors,
        window,
        vec![Message::Edit(Edit::Port("2222".to_owned()))],
    );
    let asked = editors.update(window, Message::Cancel);
    assert!(!asked.closed);
    assert!(state(&editors, window).is_confirming_discard());
    let again = Ui::new(editors.view(window)).tap(Named::Escape);
    assert!(
        matches!(again[..], [Message::KeepEditing]),
        "Escape answers the question with keep editing: {again:?}"
    );

    send(&mut editors, window, vec![Message::KeepEditing]);
    assert!(!state(&editors, window).is_confirming_discard());
    let discarded = editors.update(window, Message::Discard);
    assert!(discarded.closed && !editors.is_open(window));
}

#[test]
fn enter_saves_and_tab_reaches_every_drawn_control() {
    let (lab, sessions) = two_ssh();
    let (_dir, editors, window) = opened(&[lab], &sessions);
    let rows = unchanged(&editors, window);
    let resets = rows
        .iter()
        .filter(|&&field| state(&editors, window).form().offers_inherit(field))
        .count();
    assert!(resets > 0, "the unit rows offer a reset to inherited");
    let mut ui = Ui::new(editors.view(window));

    // A control for each row and for each reset to inherited, the search box and its Collapse all and Expand all buttons, the three
    // tabs, the headers of the General, Connect through, Appearance and Terminal sections,
    // "Manage credentials...", Cancel and Save.
    let controls = ui.focusables().len();
    assert_eq!(controls, rows.len() + resets + 9 + 4);
    for position in 0..controls {
        ui.tab();
        assert_eq!(ui.focused_position(), Some(position));
    }
    let entered = Ui::new(editors.view(window)).tap(Named::Enter);
    assert!(matches!(entered[..], [Message::Save]), "{entered:?}");
}

#[test]
fn the_first_focus_goes_to_the_selected_tab() {
    let (lab, sessions) = two_ssh();
    let (_dir, editors, window) = opened(&[lab], &sessions);
    let mut ui = Ui::new(editors.view(window));

    ui.focus(editors.editors[&window].ids.tab.clone());

    assert_eq!(
        ui.focused_position(),
        Some(3),
        "the tab strip follows the search box and its two buttons above it"
    );
}

#[test]
fn saving_changes_only_the_edited_field_of_every_session() {
    let (lab, sessions) = two_ssh();
    let (dir, mut editors, window) = opened(&[lab], &sessions);
    send(
        &mut editors,
        window,
        vec![Message::Edit(Edit::Port("2222".to_owned()))],
    );

    let saved = editors.update(window, Message::Save);

    assert!(saved.closed, "a saved window closes");
    assert!(!editors.is_open(window));
    for before in sessions {
        let after = stored(dir.path(), before.id);
        let ProtocolConfig::Ssh(mut expected) = before.protocol.clone() else {
            panic!("ssh");
        };
        expected.port = Some(2222);
        assert_eq!(
            after,
            Session {
                protocol: ProtocolConfig::Ssh(expected),
                ..before
            },
            "the hosts differ and stay different"
        );
    }
}

#[test]
fn an_invalid_value_blocks_the_save_and_writes_nothing() {
    let (lab, sessions) = two_ssh();
    let (dir, mut editors, window) = opened(&[lab], &sessions);
    send(
        &mut editors,
        window,
        vec![Message::Edit(Edit::Port("many".to_owned()))],
    );

    let saved = editors.update(window, Message::Save);

    assert!(!saved.closed);
    let state = state(&editors, window);
    assert_eq!(
        state.errors().first().map(|error| error.field),
        Some(FieldId::Port)
    );
    for session in &sessions {
        assert_eq!(&stored(dir.path(), session.id), session);
    }
}

#[test]
fn a_session_that_cannot_be_saved_is_listed_and_the_others_keep_the_change() {
    let (lab, sessions) = two_ssh();
    let (dir, store) = store_with(std::slice::from_ref(&lab), &sessions);
    let (mut editors, window, generation) = opening(dir.path(), &sessions);
    let result = Arc::new(store.load_bulk(&ids_of(&sessions), None));
    let _ = editors.update(window, Message::BulkLoaded { generation, result });
    send(
        &mut editors,
        window,
        vec![Message::Edit(Edit::Port("2222".to_owned()))],
    );
    // Deleted by another process after the window read it.
    delete_session(&store, sessions[1].id);

    let saved = editors.update(window, Message::Save);

    assert!(!saved.closed, "the window stays open");
    let state = state(&editors, window);
    let [line] = state.failed() else {
        panic!("one session failed: {:?}", state.failed());
    };
    assert!(line.starts_with("b: "), "{line}");
    assert!(state.save_error().is_some());
    assert!(texts(editors.view(window)).contains(line));
    let ProtocolConfig::Ssh(config) = stored(dir.path(), sessions[0].id).protocol else {
        panic!("ssh");
    };
    assert_eq!(config.port, Some(2222), "the other session was saved");
}

#[test]
fn a_problem_of_the_tag_lists_is_named_by_the_tags_tab() {
    let (lab, mut sessions) = two_ssh();
    let full: Vec<String> = (0..Tags::MAX_COUNT).map(|at| format!("tag{at}")).collect();
    for session in &mut sessions {
        session.tags = Tags::normalize(&full).expect("tags");
    }
    let (_dir, mut editors, window) = opened(&[lab], &sessions);

    send(
        &mut editors,
        window,
        vec![
            Message::Edit(Edit::Tags(ListEdit::Input("one more".to_owned()))),
            Message::Edit(Edit::Tags(ListEdit::Add)),
            Message::Save,
        ],
    );

    assert_eq!(state(&editors, window).problems().len(), 1);
    let shown = texts(editors.view(window));
    let start = format!("{}: ", strings::EDITOR_TAB_TAGS);
    assert!(
        shown.iter().any(|line| line.starts_with(&start)),
        "{shown:?}"
    );
}

#[test]
fn many_unsaved_sessions_leave_the_buttons_in_the_smallest_window() {
    let lab = folder("Lab", None);
    let sessions: Vec<Session> = (0..30)
        .map(|at| ssh_session(&format!("web{at:02}"), lab.id, "h"))
        .collect();
    let (dir, store) = store_with(std::slice::from_ref(&lab), &sessions);
    let (mut editors, window, generation) = opening(dir.path(), &sessions);
    let result = Arc::new(store.load_bulk(&ids_of(&sessions), None));
    let _ = editors.update(window, Message::BulkLoaded { generation, result });
    send(
        &mut editors,
        window,
        vec![Message::Edit(Edit::Port("2222".to_owned()))],
    );
    for session in &sessions[1..] {
        delete_session(&store, session.id);
    }
    let _ = editors.update(window, Message::Save);
    assert_eq!(state(&editors, window).failed().len(), 29);

    let smallest = ChildKind::BulkProperties.min_size();
    let save = editors.editors[&window].ids.save.clone();
    let mut ui = Ui::sized(editors.view(window), smallest);

    let bounds = ui.focusable_bounds(save).expect("Save");
    assert!(
        bounds.height > 20.0 && bounds.y + bounds.height <= smallest.height,
        "{bounds:?}"
    );
}

#[test]
fn asking_again_for_the_same_sessions_finds_the_window_whatever_the_order() {
    let (lab, sessions) = two_ssh();
    let (_dir, editors, window) = opened(&[lab], &sessions);
    let [first, second] = [sessions[0].id, sessions[1].id];

    assert_eq!(editors.window_for(&[second, first]), Some(window));
    assert_eq!(editors.window_for(&[first]), None, "another selection");
    assert_eq!(editors.window_for(&[]), None);
}

#[test]
fn a_deleted_session_leaves_the_selection_and_the_window_closes_with_the_last_one() {
    let lab = folder("Lab", None);
    let sessions = vec![
        ssh_session("a", lab.id, "10.0.0.1"),
        of_kind(ProtocolKind::Serial, "b", &lab),
    ];
    let (_dir, mut editors, window) = opened(std::slice::from_ref(&lab), &sessions);
    assert_eq!(state(&editors, window).tabs(), [Tab::General, Tab::Tags]);
    send(
        &mut editors,
        window,
        vec![Message::Edit(Edit::Folder(None))],
    );

    let left = editors.session_deleted(sessions[1].id);

    assert_eq!(
        left,
        [BulkDeleted {
            window,
            name: Some("b".to_owned()),
            closed: false
        }]
    );
    assert_eq!(editors.title(window), strings::bulk_title(1));
    assert_eq!(
        state(&editors, window).tabs(),
        [Tab::General, Tab::Protocol(ProtocolKind::Ssh), Tab::Tags],
        "the SSH sessions' tab appears when the odd one leaves"
    );
    assert!(
        state(&editors, window).form().is_dirty(),
        "the change survives"
    );
    assert!(editors.session_deleted(SessionId::random()).is_empty());

    let last = editors.session_deleted(sessions[0].id);

    assert_eq!(last.len(), 1);
    assert!(last[0].closed);
    assert!(!editors.is_open(window));
}

#[test]
fn a_load_that_finishes_for_an_earlier_opening_is_ignored() {
    let (lab, sessions) = two_ssh();
    let (dir, store) = store_with(&[lab], &sessions);
    let (mut editors, window, generation) = opening(dir.path(), &sessions);

    let _ = editors.update(
        window,
        Message::BulkLoaded {
            generation: generation + 1,
            result: Arc::new(store.load_bulk(&ids_of(&sessions), None)),
        },
    );

    assert!(matches!(editors.editors[&window].state, State::Loading));
}

fn three_ssh() -> (Folder, Vec<Session>) {
    let (lab, mut sessions) = two_ssh();
    sessions.push(ssh_session("c", lab.id, "10.0.0.3"));
    (lab, sessions)
}

#[test]
fn sessions_deleted_while_the_window_loads_are_reported_once() {
    let (lab, sessions) = three_ssh();
    let (dir, store) = store_with(&[lab], &sessions[..2]);
    let (mut editors, window, generation) = opening(dir.path(), &sessions);
    let result = Arc::new(store.load_bulk(&ids_of(&sessions), None));

    let loaded = editors.update(window, Message::BulkLoaded { generation, result });

    assert_eq!(loaded.vanished, 1);
    assert!(!loaded.closed);
    assert_eq!(editors.editors[&window].selection.len(), 2);
    assert!(matches!(editors.editors[&window].state, State::Ready(_)));
    assert_eq!(editors.update(window, Message::Cancel).vanished, 0);
}

#[test]
fn a_load_that_finds_every_session_deleted_reports_them_and_closes() {
    let (lab, sessions) = three_ssh();
    let (dir, store) = store_with(&[lab], &sessions[..1]);
    let (mut editors, window, generation) = opening(dir.path(), &sessions);
    let mut data = store
        .load_bulk(&ids_of(&sessions), None)
        .expect("one session is stored");
    data.sessions.clear();

    let loaded = editors.update(
        window,
        Message::BulkLoaded {
            generation,
            result: Arc::new(Ok(data)),
        },
    );

    assert!(loaded.closed);
    assert_eq!(loaded.vanished, 3);
    assert!(!editors.is_open(window));
}

#[test]
fn a_load_that_finds_every_session_reports_none_vanished() {
    let (lab, sessions) = three_ssh();
    let (dir, store) = store_with(&[lab], &sessions);
    let (mut editors, window, generation) = opening(dir.path(), &sessions);
    let result = Arc::new(store.load_bulk(&ids_of(&sessions), None));

    let loaded = editors.update(window, Message::BulkLoaded { generation, result });

    assert_eq!(loaded.vanished, 0);
    assert!(!loaded.closed);
    assert_eq!(editors.editors[&window].selection.len(), 3);
}

#[test]
fn a_selection_that_no_longer_exists_shows_a_failure_that_closes() {
    let (lab, sessions) = two_ssh();
    let (dir, store) = store_with(&[lab], &[]);
    let (mut editors, window, generation) = opening(dir.path(), &sessions);

    let _ = editors.update(
        window,
        Message::BulkLoaded {
            generation,
            result: Arc::new(store.load_bulk(&ids_of(&sessions), None)),
        },
    );
    assert!(matches!(editors.editors[&window].state, State::Failed(_)));

    let closed = editors.update(window, Message::Cancel);
    assert!(closed.closed);
}

#[test]
fn without_a_data_dir_the_window_reports_the_store_as_unavailable() {
    let mut editors = BulkEditors::default();
    let window = window::Id::unique();

    let _task = editors.open(
        window,
        &[SessionId::random()],
        Vec::new(),
        FieldPolicy::default(),
        None,
    );

    assert!(matches!(editors.editors[&window].state, State::Failed(_)));
}

#[test]
fn the_title_counts_the_selected_sessions() {
    let (lab, sessions) = two_ssh();
    let (_dir, editors, window) = opened(&[lab], &sessions);

    assert_eq!(editors.title(window), strings::bulk_title(2));
    assert!(editors.title(window).contains('2'));
}

#[test]
fn a_window_without_an_editor_can_always_be_closed() {
    let mut editors = BulkEditors::default();

    let updated = editors.update(window::Id::unique(), Message::CloseRequested);

    assert!(updated.closed);
}

/// A full path that exists on no machine; the tests never touch it.
fn shared_folder() -> std::path::PathBuf {
    std::path::PathBuf::from(if cfg!(windows) {
        "C:\\transitus-share"
    } else {
        "/transitus-share"
    })
}

fn rdp_sharing(name: &str, folder: &Folder, read_only: bool) -> Session {
    let mut session = of_kind(ProtocolKind::Rdp, name, folder);
    let ProtocolConfig::Rdp(config) = &mut session.protocol else {
        panic!("rdp");
    };
    config.channels.drive = Some(RdpShare::On(RdpDriveShare {
        read_only,
        ..RdpDriveShare::new(shared_folder())
    }));
    session
}

#[test]
fn a_bulk_rdp_edit_stores_only_the_edited_unit() {
    use transitus_core::model::ClipboardSharing;

    let lab = folder("Lab", None);
    let sessions = vec![
        of_kind(ProtocolKind::Rdp, "a", &lab),
        of_kind(ProtocolKind::Rdp, "b", &lab),
    ];
    let (dir, mut editors, window) = opened(std::slice::from_ref(&lab), &sessions);
    let rdp = |edit| Message::Edit(Edit::Protocol(ProtocolEdit::Rdp(edit)));
    send(
        &mut editors,
        window,
        vec![
            Message::Tab(Tab::Protocol(ProtocolKind::Rdp)),
            rdp(RdpEdit::Clipboard(ClipboardSharing::ToRemote)),
        ],
    );

    assert!(editors.update(window, Message::Save).closed);
    for before in &sessions {
        let (ProtocolConfig::Rdp(original), ProtocolConfig::Rdp(mut saved)) =
            (&before.protocol, stored(dir.path(), before.id).protocol)
        else {
            panic!("rdp");
        };
        assert_eq!(saved.channels.clipboard, Some(ClipboardSharing::ToRemote));
        saved.channels.clipboard = None;
        assert_eq!(&saved, original, "every other unit stays unset");
    }
}

#[test]
fn making_a_read_only_drive_writable_in_bulk_asks_for_the_warning_to_be_accepted() {
    let lab = folder("Lab", None);
    let sessions = vec![rdp_sharing("a", &lab, true), rdp_sharing("b", &lab, true)];
    let (dir, mut editors, window) = opened(std::slice::from_ref(&lab), &sessions);
    let rdp = |edit| Message::Edit(Edit::Protocol(ProtocolEdit::Rdp(edit)));
    send(
        &mut editors,
        window,
        vec![
            Message::Tab(Tab::Protocol(ProtocolKind::Rdp)),
            rdp(RdpEdit::DriveReadOnly(false)),
        ],
    );
    let accept = strings::EDITOR_RDP_DRIVE_ACCEPT.to_owned();
    assert!(
        texts(editors.view(window)).contains(&accept),
        "the accept tick is offered"
    );

    let blocked = editors.update(window, Message::Save);

    assert!(!blocked.closed);
    let errors = state(&editors, window).errors();
    assert_eq!(
        errors.first().map(|error| (error.field, error.kind)),
        Some((
            FieldId::RdpDrive,
            ErrorKind::RdpDrive(DriveProblem::NotAccepted)
        ))
    );
    for session in &sessions {
        assert_eq!(&stored(dir.path(), session.id), session, "nothing written");
    }

    send(
        &mut editors,
        window,
        vec![rdp(RdpEdit::DriveAccepted(true))],
    );
    let saved = editors.update(window, Message::Save);

    assert!(saved.closed);
    for before in &sessions {
        let ProtocolConfig::Rdp(config) = stored(dir.path(), before.id).protocol else {
            panic!("rdp");
        };
        assert_eq!(
            config.channels.drive,
            Some(RdpShare::On(RdpDriveShare::new(shared_folder()))),
            "writable now, same folder"
        );
    }
}

#[test]
fn the_drive_access_can_be_changed_without_naming_a_folder() {
    let lab = folder("Lab", None);
    let sessions = vec![rdp_sharing("a", &lab, false), rdp_sharing("b", &lab, false)];
    let (dir, mut editors, window) = opened(std::slice::from_ref(&lab), &sessions);
    let rdp = |edit| Message::Edit(Edit::Protocol(ProtocolEdit::Rdp(edit)));
    send(
        &mut editors,
        window,
        vec![
            Message::Tab(Tab::Protocol(ProtocolKind::Rdp)),
            rdp(RdpEdit::DriveReadOnly(true)),
        ],
    );

    let saved = editors.update(window, Message::Save);

    assert!(saved.closed, "making a share read-only needs no warning");
    for before in &sessions {
        let ProtocolConfig::Rdp(config) = stored(dir.path(), before.id).protocol else {
            panic!("rdp");
        };
        assert_eq!(
            config.channels.drive,
            Some(RdpShare::On(RdpDriveShare {
                read_only: true,
                ..RdpDriveShare::new(shared_folder())
            }))
        );
    }
}

#[test]
fn a_mixed_remote_desktop_and_terminal_selection_offers_only_the_shared_tab_text_modes() {
    let lab = folder("Lab", None);
    let ssh = of_kind(ProtocolKind::Ssh, "a", &lab);
    let rdp = of_kind(ProtocolKind::Rdp, "b", &lab);
    let (_dir, editors, window) = opened(std::slice::from_ref(&lab), &[ssh, rdp]);
    let modes = |editors: &BulkEditors| {
        let State::Ready(state) = &editors.editors[&window].state else {
            panic!("ready");
        };
        super::super::tab_title::set_mode_options(state.form().kinds())
            .into_iter()
            .map(|choice| choice.value)
            .collect::<Vec<_>>()
    };

    let shared = modes(&editors);

    assert!(
        !shared.contains(&TabTitleMode::Host),
        "no host title on a remote desktop"
    );
    assert!(shared.contains(&TabTitleMode::Name) && shared.contains(&TabTitleMode::Template));
}

#[test]
fn a_unit_row_offers_a_reset_to_inherited_that_reads_as_a_reset_until_it_is_left_unchanged() {
    let (lab, sessions) = two_ssh();
    let (_dir, mut editors, window) = opened(&[lab], &sessions);
    let count = |editors: &BulkEditors, wanted: &str| {
        texts(editors.view(window))
            .iter()
            .filter(|shown| *shown == wanted)
            .count()
    };
    let units = unchanged(&editors, window)
        .into_iter()
        .filter(|&field| state(&editors, window).form().offers_inherit(field))
        .count();
    assert!(units > 0);
    assert_eq!(count(&editors, strings::EDITOR_RESET_INHERITED), units);
    assert_eq!(count(&editors, strings::BULK_INHERITED), 0);

    send(
        &mut editors,
        window,
        vec![Message::Edit(Edit::inherit(FieldId::Port))],
    );

    assert_eq!(count(&editors, strings::BULK_INHERITED), 1);
    assert_eq!(
        count(&editors, strings::EDITOR_RESET_INHERITED),
        units - 1,
        "a reset row offers no second reset"
    );
    assert_eq!(count(&editors, strings::BULK_RESET), 1);
    assert_eq!(
        inputs(editors.view(window)).len(),
        7,
        "no port field while it is reset: the search box, the description, host and scrollback remain"
    );
    assert!(state(&editors, window).form().is_dirty());

    send(&mut editors, window, vec![Message::Reset(FieldId::Port)]);

    assert_eq!(count(&editors, strings::BULK_INHERITED), 0);
    assert_eq!(count(&editors, strings::EDITOR_RESET_INHERITED), units);
    assert!(!state(&editors, window).form().is_dirty());
}

#[test]
fn the_remote_action_bar_row_is_on_the_rdp_and_vnc_tabs() {
    for (kind, field) in [
        (ProtocolKind::Rdp, FieldId::RdpActionBar),
        (ProtocolKind::Rdp, FieldId::RdpActionBarPosition),
        (ProtocolKind::Vnc, FieldId::VncActionBar),
    ] {
        let lab = folder("Lab", None);
        let sessions = [of_kind(kind, "a", &lab), of_kind(kind, "b", &lab)];
        let (_dir, mut editors, window) = opened(std::slice::from_ref(&lab), &sessions);

        send(
            &mut editors,
            window,
            vec![Message::Tab(Tab::Protocol(kind))],
        );

        let fields = unchanged(&editors, window);
        assert!(fields.contains(&field), "{field:?} in {fields:?}");
    }
}

fn two_ssh_sessions() -> (tempfile::TempDir, BulkEditors, window::Id) {
    let lab = folder("Lab", None);
    let sessions = [
        of_kind(ProtocolKind::Ssh, "a", &lab),
        of_kind(ProtocolKind::Ssh, "b", &lab),
    ];
    opened(std::slice::from_ref(&lab), &sessions)
}

fn search(editors: &mut BulkEditors, window: window::Id, query: &str) {
    send(
        editors,
        window,
        vec![Message::FieldSearch(query.to_owned())],
    );
}

#[test]
fn a_bulk_search_shows_only_the_rows_that_match_and_an_empty_one_shows_all() {
    let (_dir, mut editors, window) = two_ssh_sessions();
    let keepalive = strings::EDITOR_LABEL_KEEPALIVE_PROFILE.to_owned();
    let description = strings::EDITOR_LABEL_DESCRIPTION.to_owned();
    let everything = texts(editors.view(window));
    assert!(everything.contains(&keepalive) && everything.contains(&description));

    search(&mut editors, window, "keepalive");
    let narrowed = texts(editors.view(window));
    assert!(narrowed.contains(&keepalive));
    assert!(!narrowed.contains(&description));

    search(&mut editors, window, "");
    assert_eq!(texts(editors.view(window)), everything);
}

#[test]
fn a_bulk_search_counts_the_tabs_and_moves_to_the_first_tab_with_a_match() {
    let (_dir, mut editors, window) = two_ssh_sessions();

    search(&mut editors, window, "agent");

    assert_eq!(
        state(&editors, window).tab(),
        Tab::Protocol(ProtocolKind::Ssh)
    );
    let shown = texts(editors.view(window));
    assert!(shown.contains(&format!("{} (0)", strings::EDITOR_TAB_GENERAL)));
    assert!(shown.contains(&strings::EDITOR_AGENT_FORWARDING_CHECK.to_owned()));
    assert!(!state(&editors, window).form().is_dirty(), "not an edit");
}

#[test]
fn a_bulk_search_matches_the_tags_tab_on_tag_text() {
    let (_dir, mut editors, window) = two_ssh_sessions();
    for tag in ["production", "staging"] {
        send(
            &mut editors,
            window,
            vec![
                Message::Edit(Edit::Tags(ListEdit::Input(tag.to_owned()))),
                Message::Edit(Edit::Tags(ListEdit::Add)),
            ],
        );
    }

    search(&mut editors, window, "produc");

    assert_eq!(state(&editors, window).tab(), Tab::Tags);
    let shown = texts(editors.view(window));
    assert!(shown.contains(&"production".to_owned()));
    assert!(!shown.contains(&"staging".to_owned()));
}

#[test]
fn ctrl_f_asks_for_the_search_box_and_escape_clears_before_it_cancels() {
    use iced::keyboard::Modifiers;

    use crate::dialogs::keys::harness::letter;

    let (_dir, mut editors, window) = two_ssh_sessions();
    let editor = &editors.editors[&window];
    let sent = Ui::new(editor.view()).send(&[letter("f", Modifiers::CTRL)], None);
    assert_eq!(format!("{sent:?}"), "[FocusFieldSearch]");

    search(&mut editors, window, "keepalive");
    let sent = Ui::new(editors.editors[&window].view()).tap(Named::Escape);
    assert_eq!(format!("{sent:?}"), "[FieldSearchCleared]");
    send(&mut editors, window, sent);

    let sent = Ui::new(editors.editors[&window].view()).tap(Named::Escape);
    assert_eq!(format!("{sent:?}"), "[Cancel]");
}

fn of_two(kind: ProtocolKind) -> (tempfile::TempDir, EditorStore, Vec<Session>) {
    let lab = folder("Lab", None);
    let sessions = vec![of_kind(kind, "a", &lab), of_kind(kind, "b", &lab)];
    let (dir, store) = store_with(std::slice::from_ref(&lab), &sessions);
    (dir, store, sessions)
}

#[tokio::test]
async fn a_remote_desktop_selection_lists_the_hosts_once_and_other_selections_never() {
    use super::super::host_probe::test_support::{counting_probe, outputs};

    for (kind, asked) in [(ProtocolKind::Ssh, 0), (ProtocolKind::Rdp, 1)] {
        let (dir, store, sessions) = of_two(kind);
        let (mut editors, window, generation) = opening(dir.path(), &sessions);
        let (probe, listed) = counting_probe(&["Fake Reader 0"]);
        editors.editors.get_mut(&window).expect("open").probe = probe;
        let loaded = || Message::BulkLoaded {
            generation,
            result: Arc::new(store.load_bulk(&ids_of(&sessions), None)),
        };

        let mut found = outputs(editors.update(window, loaded()).task).await;

        assert_eq!(found.len(), asked, "{kind:?}");
        assert_eq!(listed.load(Ordering::SeqCst), asked, "{kind:?}");
        if let Some(answer) = found.pop() {
            let _ = editors.update(window, answer);
            assert_eq!(
                state(&editors, window).context().smartcard_readers,
                ["Fake Reader 0"]
            );
        }
        let again = outputs(editors.update(window, loaded()).task).await;
        assert!(again.is_empty(), "listed once per opening");
        assert_eq!(listed.load(Ordering::SeqCst), asked);
    }
}

#[tokio::test]
async fn the_hosts_of_a_window_opened_earlier_are_ignored() {
    use super::super::host_probe::HostChoices;

    let (dir, store, sessions) = of_two(ProtocolKind::Rdp);
    let (mut editors, window, generation) = opening(dir.path(), &sessions);
    let result = Arc::new(store.load_bulk(&ids_of(&sessions), None));
    let _ = editors.update(window, Message::BulkLoaded { generation, result });

    let _ = editors.update(
        window,
        Message::HostListed {
            generation: generation + 1,
            choices: Arc::new(HostChoices {
                monitors: Vec::new(),
                readers: vec!["Stale".to_owned()],
            }),
        },
    );

    assert!(
        state(&editors, window)
            .context()
            .smartcard_readers
            .is_empty()
    );
}

#[test]
fn the_vault_is_read_with_the_load_and_not_when_the_window_opens() {
    use transitus_core::logging::Secret;
    use transitus_vault::{EntryKind, MasterPasswordKek, Vault, VaultEntry};

    let (dir, store, sessions) = of_two(ProtocolKind::Ssh);
    let vault_dir = tempfile::tempdir().expect("tempdir");
    let kek = MasterPasswordKek::for_tests(Secret::new("pass".to_owned())).expect("kek");
    let mut vault = Vault::create(vault_dir.path(), &kek).expect("vault");
    let mut entry = VaultEntry::new(EntryKind::Password(Secret::new("pw".to_owned())));
    entry.label = Some("prod".to_owned());
    vault.put_entry(&entry).expect("put");
    let lock = crate::session_lock::SessionLock::new(Some(vault));
    let mut editors = BulkEditors::default();
    editors.set_data_dir(dir.path());
    let window = window::Id::unique();

    let _load = editors.open(
        window,
        &ids_of(&sessions),
        Credentials::Read(lock.credential_reader()),
        FieldPolicy::default(),
        None,
    );

    let editor = &editors.editors[&window];
    assert!(editor.credentials.is_none(), "not listed on the UI thread");
    let generation = editor.generation;
    let data = read(
        dir.path(),
        &ids_of(&sessions),
        None,
        Some(&lock.credential_reader()),
    );
    let _ = editors.update(
        window,
        Message::BulkLoaded {
            generation,
            result: Arc::new(data),
        },
    );
    let names = &state(&editors, window).context().credentials;
    assert_eq!(names.len(), 1);
    assert_eq!(names[0].label(), Some("prod"));
    drop(store);
}

#[test]
fn collapse_all_and_expand_all_close_and_open_every_section_and_the_settings_set_the_start() {
    let (lab, sessions) = two_ssh();
    let (_dir, mut editors, window) = opened(&[lab], &sessions);
    assert_eq!(
        state(&editors, window).open_sections().len(),
        SectionId::ALL.len()
    );

    let _ = editors.update(window, Message::CollapseAll);
    assert!(state(&editors, window).open_sections().is_empty());

    let policy = FieldPolicy::default().with_sections(super::super::SectionSettings {
        collapse: true,
        expand_on_search: false,
    });
    let bulk = BulkState::new(
        BulkForm::from_sessions(&sessions, policy),
        super::super::store::EditorContext::default(),
    );
    assert_eq!(bulk.open_sections().len(), 1);
    assert!(!bulk.expand_on_search());
}

/// Every field of the editor.
const EVERY_FIELD: [FieldId; 94] = [
    FieldId::Name,
    FieldId::Description,
    FieldId::Tags,
    FieldId::Accent,
    FieldId::Notes,
    FieldId::Folder,
    FieldId::Protocol,
    FieldId::ProtocolProfile,
    FieldId::Host,
    FieldId::Port,
    FieldId::Credential,
    FieldId::CleartextCredential,
    FieldId::Jump,
    FieldId::JumpSession,
    FieldId::ProxyHost,
    FieldId::ProxyPort,
    FieldId::ProxyUser,
    FieldId::ProxyCredential,
    FieldId::ProxyVersion,
    FieldId::TerminalColor,
    FieldId::TerminalHighlight,
    FieldId::TerminalKeepalive,
    FieldId::TerminalKeyMapping,
    FieldId::SessionLogging,
    FieldId::TerminalCopyOnSelect,
    FieldId::TerminalConfirmPaste,
    FieldId::TerminalAlternateScroll,
    FieldId::TerminalWordDelimiters,
    FieldId::TerminalCursorBlink,
    FieldId::TerminalScrollback,
    FieldId::TerminalTextBlink,
    FieldId::TerminalFontFamily,
    FieldId::TerminalFontSize,
    FieldId::TerminalLineHeight,
    FieldId::TerminalLetterSpacing,
    FieldId::TerminalBoldIsBright,
    FieldId::TerminalBoldWeight,
    FieldId::TerminalScriptsRead,
    FieldId::TabTitle,
    FieldId::TabTitleTemplate,
    FieldId::SshUsername,
    FieldId::SshAuthMethod,
    FieldId::SshProfile,
    FieldId::Forwarding,
    FieldId::ForwardBinds,
    FieldId::AgentForwarding,
    FieldId::X11,
    FieldId::SshAlgorithms,
    FieldId::SshDelegation,
    FieldId::SshSmartCardKey,
    FieldId::SshTransferMode,
    FieldId::TransferLimit,
    FieldId::SshPortKnock,
    FieldId::ConnectTimeout,
    FieldId::ConnectAttempts,
    FieldId::TelnetTerminalType,
    FieldId::SerialDevice,
    FieldId::SerialBaudRate,
    FieldId::SerialDataBits,
    FieldId::SerialParity,
    FieldId::SerialStopBits,
    FieldId::SerialFlowControl,
    FieldId::VncSecurity,
    FieldId::VncUsername,
    FieldId::VncPlaintext,
    FieldId::VncViewOnly,
    FieldId::VncScale,
    FieldId::VncClipboard,
    FieldId::VncActionBar,
    FieldId::RdpNla,
    FieldId::RdpScale,
    FieldId::RdpMonitors,
    FieldId::RdpClipboard,
    FieldId::RdpDrive,
    FieldId::RdpDriveReadOnly,
    FieldId::RdpSmartCard,
    FieldId::RdpSmartCardSignIn,
    FieldId::RdpWebAuthn,
    FieldId::RdpWebAuthnPrompt,
    FieldId::RdpAudioOutput,
    FieldId::RdpH264,
    FieldId::RdpGraphicsPipeline,
    FieldId::RdpActionBar,
    FieldId::RdpActionBarPosition,
    FieldId::RdpGateway,
    FieldId::RdpGatewayHost,
    FieldId::RdpGatewayPort,
    FieldId::RdpGatewaySignIn,
    FieldId::RdpGatewayUsage,
    FieldId::RdpGatewayTransport,
    FieldId::RdpGatewayVault,
    FieldId::FtpSecurity,
    FieldId::FtpUsername,
    FieldId::FtpPassive,
];

/// The summary line of the window, if it shows one.
fn summary(editors: &BulkEditors, window: window::Id) -> Option<String> {
    texts(editors.view(window))
        .into_iter()
        .find(|text| text.starts_with("Changes in "))
}

#[test]
fn the_summary_lists_each_changed_setting_and_the_session_count() {
    let (lab, sessions) = two_ssh();
    let (_dir, mut editors, window) = opened(&[lab], &sessions);
    assert_eq!(summary(&editors, window), None);

    send(
        &mut editors,
        window,
        vec![
            Message::Edit(Edit::Port("2222".to_owned())),
            Message::Edit(Edit::Description("Rack 4".to_owned())),
        ],
    );

    let shown = summary(&editors, window).expect("a summary");
    assert!(shown.starts_with("Changes in 2 sessions: "), "{shown}");
    assert!(shown.contains(strings::EDITOR_LABEL_PORT), "{shown}");
    assert!(shown.contains(strings::EDITOR_LABEL_DESCRIPTION), "{shown}");
    assert!(!shown.contains("2222"), "no values: {shown}");
}

/// What the summary calls a change of `field` alone; the rows of one unit share its name.
fn summary_name(field: FieldId) -> &'static str {
    match field {
        FieldId::Description => "Description",
        FieldId::Tags => "Tags",
        FieldId::Accent => "Color",
        FieldId::Folder => "Folder",
        FieldId::ProtocolProfile => "Protocol profile",
        FieldId::Host => "Host",
        FieldId::Port => "Port",
        FieldId::Credential => "Credential",
        FieldId::Jump
        | FieldId::JumpSession
        | FieldId::ProxyHost
        | FieldId::ProxyPort
        | FieldId::ProxyUser
        | FieldId::ProxyCredential
        | FieldId::ProxyVersion => "Connect through",
        FieldId::TerminalColor => "Color profile",
        FieldId::TerminalHighlight => "Highlight profile",
        FieldId::TerminalKeepalive => "Keepalive profile",
        FieldId::TerminalKeyMapping => "Key mapping",
        FieldId::SessionLogging => "Logging",
        FieldId::TerminalCursorBlink => "Cursor blinks",
        FieldId::TerminalScrollback => "Scrollback lines",
        FieldId::TerminalTextBlink => "Blinking text",
        FieldId::TerminalFontFamily => "Font",
        FieldId::TerminalFontSize => "Font size",
        FieldId::TerminalLineHeight => "Line height",
        FieldId::TerminalLetterSpacing => "Letter spacing",
        FieldId::TerminalBoldIsBright => "Bold uses bright colors",
        FieldId::TerminalBoldWeight => "Bold weight",
        FieldId::TerminalScriptsRead => "Scripts may read this tab",
        FieldId::TabTitle => "Show in tab",
        FieldId::TabTitleTemplate => "Show in tab, Template",
        FieldId::SshUsername => "Username",
        FieldId::SshAuthMethod => "Authentication",
        FieldId::SshProfile => "Algorithm profile",
        FieldId::Forwarding => "Port forwards",
        FieldId::AgentForwarding => "Forward the SSH agent",
        FieldId::X11 => "X11 forwarding",
        FieldId::SshAlgorithms => "Protocol algorithm override",
        FieldId::SshDelegation => "Delegate Kerberos ticket",
        FieldId::SshSmartCardKey => "Smart card key (optional)",
        FieldId::SshTransferMode => "File transfer",
        FieldId::TransferLimit => "Transfers at once",
        FieldId::SshPortKnock => "Knock sequence",
        FieldId::ConnectTimeout => "Connect timeout (seconds)",
        FieldId::ConnectAttempts => "Connect attempts",
        other => panic!("no expected name for {other:?}"),
    }
}

#[test]
fn every_settable_field_appears_in_the_summary() {
    let (lab, sessions) = two_ssh();
    let (_dir, mut editors, window) = opened(&[lab], &sessions);
    let settable: Vec<FieldId> = EVERY_FIELD
        .into_iter()
        .filter(|field| state(&editors, window).form().applies_to_all(*field))
        .collect();
    assert!(settable.len() > 20, "{settable:?}");

    for field in settable {
        let State::Ready(ready) = &mut editors.editors.get_mut(&window).expect("window").state
        else {
            panic!("the editor is not ready");
        };
        // The template row is only drawn while the tab title comes from a template.
        if field == FieldId::TabTitleTemplate {
            ready.edit(Edit::TabTitle(TabTitleEdit::Mode(TabTitleMode::Template)));
        }
        ready.touch(field);
        let shown = summary(&editors, window).expect("a summary");
        let names = shown.split_once(": ").map_or("", |(_, names)| names);
        assert_eq!(names, summary_name(field), "{field:?}");
        let State::Ready(ready) = &mut editors.editors.get_mut(&window).expect("window").state
        else {
            panic!("the editor is not ready");
        };
        ready.reset(field);
        if field == FieldId::TabTitleTemplate {
            ready.reset(FieldId::TabTitle);
        }
    }
}

#[test]
fn a_mixed_selection_marks_general_for_a_protocol_error() {
    let lab = folder("Lab", None);
    let ssh = of_kind(ProtocolKind::Ssh, "a", &lab);
    let ftp = of_kind(ProtocolKind::Ftp, "b", &lab);
    let (_dir, mut editors, window) = opened(std::slice::from_ref(&lab), &[ssh, ftp]);

    send(
        &mut editors,
        window,
        vec![
            Message::Edit(Edit::Host("bad host".to_owned())),
            Message::Save,
        ],
    );

    assert_eq!(state(&editors, window).tab_of(FieldId::Port), Tab::General);
    let shown = texts(editors.view(window));
    assert!(shown.contains(&"General (1 error)".to_owned()), "{shown:?}");
}
