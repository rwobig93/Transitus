use transitus_core::model::{Folder, ProtocolConfig, Session};
use transitus_core::storage::TypedStore;

use super::store::test_support::{folder, ssh_session, store_with};
use super::*;

fn loaded(editor: &mut SessionEditor, store: &EditorStore, edit: Option<SessionId>) {
    let generation = editor.generation;
    let result = Arc::new(store.load_data(edit, None));
    let _ = editor.update(Message::Loaded { generation, result });
    // The rows under test are drawn only in an expanded section.
    let _ = editor.update(Message::ExpandAll);
}

#[test]
fn a_new_session_is_created_through_the_dialog_messages() {
    let lab: Folder = folder("Lab", None);
    let (dir, store) = store_with(std::slice::from_ref(&lab), &[]);
    let mut editor = SessionEditor::default();
    editor.set_data_dir(dir.path());

    let _load = editor.open_new(Some(lab.id), Vec::new(), FieldPolicy::default(), None);
    assert!(editor.state().is_none(), "loading");
    loaded(&mut editor, &store, None);
    assert!(editor.state().is_some());
    let _ = editor.update(Message::Edit(Edit::Name("core".to_owned())));
    let _ = editor.update(Message::Edit(Edit::Host("10.0.0.1".to_owned())));
    let id = editor.state().expect("ready").form().id();
    let _ = editor.update(Message::Save);

    assert!(editor.dialog.is_none(), "a saved dialog closes");
    let saved: Session = TypedStore::<Session>::open(dir.path(), 1)
        .expect("open")
        .load(id)
        .expect("stored")
        .into_value();
    assert_eq!(saved.name, "core");
    assert_eq!(saved.folder, Some(lab.id));
}

#[test]
fn save_switches_a_localhost_host_to_a_local_shell_first_and_the_next_save_stores_it() {
    let lab: Folder = folder("Lab", None);
    let (dir, store) = store_with(std::slice::from_ref(&lab), &[]);
    let mut editor = SessionEditor::default();
    editor.set_data_dir(dir.path());
    let _load = editor.open_new(Some(lab.id), Vec::new(), FieldPolicy::default(), None);
    loaded(&mut editor, &store, None);
    let _ = editor.update(Message::Edit(Edit::Name("self".to_owned())));
    let _ = editor.update(Message::Edit(Edit::Host("localhost".to_owned())));
    let id = editor.state().expect("ready").form().id();

    let _ = editor.update(Message::Save);

    let state = editor
        .state()
        .expect("the switch is shown before it is saved");
    assert_eq!(state.form().kind(), ProtocolKind::LocalShell);
    assert!(state.form().switched_to_local());

    let _ = editor.update(Message::Save);

    assert!(editor.dialog.is_none(), "the second save stores it");
    let saved: Session = TypedStore::<Session>::open(dir.path(), 1)
        .expect("open")
        .load(id)
        .expect("stored")
        .into_value();
    assert!(matches!(saved.protocol, ProtocolConfig::LocalShell(_)));
}

#[test]
fn enter_in_the_host_field_commits_a_localhost_host() {
    let lab: Folder = folder("Lab", None);
    let (_dir, store) = store_with(std::slice::from_ref(&lab), &[]);
    let mut editor = SessionEditor::default();
    let _load = editor.open_new(Some(lab.id), Vec::new(), FieldPolicy::default(), None);
    loaded(&mut editor, &store, None);
    let _ = editor.update(Message::Edit(Edit::Host("localhost".to_owned())));

    let _ = editor.update(Message::CommitHost);

    let state = editor.state().expect("open");
    assert_eq!(state.form().kind(), ProtocolKind::LocalShell);
    assert!(state.form().switched_to_local());
}

#[test]
fn a_blocked_save_keeps_the_dialog_open() {
    let lab = folder("Lab", None);
    let (dir, store) = store_with(std::slice::from_ref(&lab), &[]);
    let mut editor = SessionEditor::default();
    editor.set_data_dir(dir.path());
    let _load = editor.open_new(Some(lab.id), Vec::new(), FieldPolicy::default(), None);
    loaded(&mut editor, &store, None);

    let _ = editor.update(Message::Save);

    let state = editor.state().expect("still open");
    assert_eq!(state.errors().len(), 2);
}

#[test]
fn a_load_that_finishes_for_an_earlier_opening_is_ignored() {
    let lab = folder("Lab", None);
    let sw = ssh_session("sw", lab.id, "h");
    let (dir, store) = store_with(std::slice::from_ref(&lab), std::slice::from_ref(&sw));
    let mut editor = SessionEditor::default();
    editor.set_data_dir(dir.path());
    let _first = editor.open_edit(sw.id, Vec::new(), FieldPolicy::default(), None);
    let stale = editor.generation;
    let _second = editor.open_new(None, Vec::new(), FieldPolicy::default(), None);

    let _ = editor.update(Message::Loaded {
        generation: stale,
        result: Arc::new(store.load_data(Some(sw.id), None)),
    });

    assert!(
        editor.state().is_none(),
        "the second opening is still loading"
    );
}

#[test]
fn editing_a_session_that_was_removed_shows_a_failure_that_closes() {
    let lab = folder("Lab", None);
    let (dir, store) = store_with(std::slice::from_ref(&lab), &[]);
    let mut editor = SessionEditor::default();
    editor.set_data_dir(dir.path());
    let missing = SessionId::random();
    let _load = editor.open_edit(missing, Vec::new(), FieldPolicy::default(), None);

    let generation = editor.generation;
    let _ = editor.update(Message::Loaded {
        generation,
        result: Arc::new(store.load_data(Some(missing), None)),
    });
    assert!(matches!(
        editor.dialog.as_ref().map(|d| &d.state),
        Some(DialogState::Failed(_))
    ));

    let _ = editor.update(Message::Cancel);
    assert!(editor.dialog.is_none());
}

#[test]
fn without_a_data_dir_the_dialog_reports_the_store_as_unavailable() {
    let mut editor = SessionEditor::default();

    let _task = editor.open_new(None, Vec::new(), FieldPolicy::default(), None);

    assert!(matches!(
        editor.dialog.as_ref().map(|d| &d.state),
        Some(DialogState::Failed(_))
    ));
}

#[test]
fn the_vault_credentials_reach_the_picker() {
    let lab = folder("Lab", None);
    let (dir, store) = store_with(std::slice::from_ref(&lab), &[]);
    let mut editor = SessionEditor::default();
    editor.set_data_dir(dir.path());
    let credential = CredentialName::new(
        transitus_core::model::CredentialRef::random(),
        Some("prod".to_owned()),
    );
    let _load = editor.open_new(
        Some(lab.id),
        vec![credential.clone()],
        FieldPolicy::default(),
        None,
    );
    loaded(&mut editor, &store, None);

    let state = editor.state().expect("ready");
    assert_eq!(state.context().credentials, vec![credential]);

    // The credential manager changed the vault while the dialog was open.
    let renamed = CredentialName::new(
        transitus_core::model::CredentialRef::random(),
        Some("staging".to_owned()),
    );
    editor.set_credentials(vec![renamed.clone()]);
    let state = editor.state().expect("ready");
    assert_eq!(state.context().credentials, vec![renamed]);
}

#[test]
fn every_tab_of_every_protocol_builds_a_view() {
    let lab = folder("Lab", None);
    let (dir, store) = store_with(std::slice::from_ref(&lab), &[]);
    let mut editor = SessionEditor::default();
    editor.set_data_dir(dir.path());
    let _load = editor.open_new(Some(lab.id), Vec::new(), FieldPolicy::default(), None);
    loaded(&mut editor, &store, None);
    for kind in protocol_tabs::ProtocolKind::ALL {
        let _ = editor.update(Message::Edit(Edit::Kind(kind)));
        for tab in [Tab::General, Tab::Protocol(kind)] {
            let _ = editor.update(Message::Tab(tab));
            drop(editor.view(true));
        }
    }
    // A locked field and an unsaved discard prompt also draw.
    let _ = editor.update(Message::Save);
    let _ = editor.update(Message::Cancel);
    drop(editor.view(true));
}

#[test]
fn the_selected_dialog_tab_has_a_marker_and_an_underline_the_others_lack() {
    use crate::widgets::selection_cue::{Shape, probe::flags};

    let lab = folder("Lab", None);
    let (_dir, mut editor) = ready_editor(&lab);
    let tabs = editor.state().expect("ready").tabs();
    assert_eq!(tabs.len(), 3);

    for (index, tab) in tabs.iter().copied().enumerate() {
        let _ = editor.update(Message::Tab(tab));
        let expected: Vec<bool> = (0..tabs.len()).map(|other| other == index).collect();
        let state = editor.state().expect("ready");

        assert_eq!(
            flags(ready_view(state, &editor.ids, false), Shape::Marker),
            expected,
            "{tab:?}"
        );
        assert_eq!(
            flags(ready_view(state, &editor.ids, false), Shape::Bar),
            expected,
            "{tab:?}"
        );
    }
}

#[test]
fn a_protocol_kind_edit_keeps_the_saved_protocol_config_variant() {
    let lab = folder("Lab", None);
    let (dir, store) = store_with(std::slice::from_ref(&lab), &[]);
    let mut editor = SessionEditor::default();
    editor.set_data_dir(dir.path());
    let _load = editor.open_new(Some(lab.id), Vec::new(), FieldPolicy::default(), None);
    loaded(&mut editor, &store, None);
    let _ = editor.update(Message::Edit(Edit::Name("tty".to_owned())));
    let _ = editor.update(Message::Edit(Edit::Kind(
        protocol_tabs::ProtocolKind::Serial,
    )));
    let _ = editor.update(Message::Edit(Edit::Protocol(
        protocol_tabs::ProtocolEdit::Serial(protocol_tabs::SerialEdit::Device("COM5".to_owned())),
    )));
    let id = editor.state().expect("ready").form().id();

    let _ = editor.update(Message::Save);

    let saved: Session = TypedStore::<Session>::open(dir.path(), 1)
        .expect("open")
        .load(id)
        .expect("stored")
        .into_value();
    let ProtocolConfig::Serial(config) = saved.protocol else {
        panic!("serial config");
    };
    assert_eq!(config.port, "COM5");
    assert_eq!(
        config.baud_rate, None,
        "a new session inherits its line settings"
    );
    assert_eq!(config.line().baud_rate, 115_200);
}

use iced::keyboard::key::Named;

use crate::dialogs::keys::harness::{Ui, letter, press};
use crate::widgets::list_editor::ListEdit;

/// The messages as the names they debug-print to (the message type is not `PartialEq`).
fn names(messages: &[Message]) -> Vec<String> {
    messages.iter().map(|m| format!("{m:?}")).collect()
}

/// How a focus id prints, to compare with what the harness reports focused.
fn named(id: &Id) -> String {
    format!("{id:?}")
}

fn ready_editor(lab: &Folder) -> (tempfile::TempDir, SessionEditor) {
    let (dir, store) = store_with(std::slice::from_ref(lab), &[]);
    let mut editor = SessionEditor::default();
    editor.set_data_dir(dir.path());
    let _load = editor.open_new(Some(lab.id), Vec::new(), FieldPolicy::default(), None);
    loaded(&mut editor, &store, None);
    (dir, editor)
}

fn view(editor: &SessionEditor) -> Ui<'_, Message> {
    Ui::new(
        editor
            .dialog
            .as_ref()
            .expect("open")
            .view(&editor.ids, false),
    )
}

fn apply(editor: &mut SessionEditor, messages: Vec<Message>) {
    for message in messages {
        let _ = editor.update(message);
    }
}

#[test]
fn a_session_is_created_and_saved_from_the_keyboard() {
    let lab = folder("Lab", None);
    let (dir, mut editor) = ready_editor(&lab);
    let _ = editor.update(Message::Edit(Edit::Name("core".to_owned())));
    let _ = editor.update(Message::Edit(Edit::Host("10.0.0.1".to_owned())));
    let id = editor.state().expect("ready").form().id();

    // The form opens on the name field and Enter, which the field does not take, saves.
    let sent = {
        let mut ui = view(&editor);
        ui.focus(editor.ids.name.clone());
        assert_eq!(ui.focused(), Some(named(&editor.ids.name)));
        ui.tap(Named::Enter)
    };
    assert_eq!(names(&sent), ["Save"]);
    apply(&mut editor, sent);

    assert!(editor.dialog.is_none(), "saved and closed");
    let saved: Session = TypedStore::<Session>::open(dir.path(), 1)
        .expect("open")
        .load(id)
        .expect("stored")
        .into_value();
    assert_eq!(saved.name, "core");
}

#[test]
fn escape_cancels_a_clean_form_even_from_inside_a_field() {
    let lab = folder("Lab", None);
    let (_dir, mut editor) = ready_editor(&lab);
    let sent = {
        let mut ui = view(&editor);
        ui.focus(editor.ids.name.clone());
        ui.send(&[press(Named::Escape, false)], None)
    };
    assert_eq!(names(&sent), ["Cancel"]);

    apply(&mut editor, sent);
    assert!(editor.dialog.is_none());
}

#[test]
fn escape_and_enter_on_the_discard_question_keep_editing_and_discarding_needs_focus() {
    let lab = folder("Lab", None);
    let (_dir, mut editor) = ready_editor(&lab);
    let _ = editor.update(Message::Edit(Edit::Name("draft".to_owned())));

    let sent = {
        let mut ui = view(&editor);
        ui.send(&[press(Named::Escape, false)], None)
    };
    assert_eq!(names(&sent), ["Cancel"], "a dirty form asks first");
    let asked = editor.update(sent.into_iter().next().expect("cancel"));
    assert!(editor.state().expect("open").is_confirming_discard());
    assert_eq!(asked.units(), 1, "the safe answer takes focus");

    // Enter and Escape answer the question with "keep editing", with nothing focused.
    {
        let mut ui = view(&editor);
        assert_eq!(names(&ui.tap(Named::Enter)), ["KeepEditing"]);
        let mut ui = view(&editor);
        assert_eq!(
            names(&ui.send(&[press(Named::Escape, false)], None)),
            ["KeepEditing"]
        );
        // Focused on "keep editing", Enter presses it; the discard button is one Tab on and
        // only a press on it discards.
        let mut ui = view(&editor);
        ui.focus(popup::focus_id(DISCARD_POPUP));
        assert_eq!(names(&ui.tap(Named::Enter)), ["KeepEditing"]);
        let mut ui = view(&editor);
        ui.focus(popup::focus_id(DISCARD_POPUP));
        ui.tab();
        assert_eq!(names(&ui.tap(Named::Enter)), ["Discard"]);
    }
    assert!(
        editor.state().is_some(),
        "none of that closed or discarded anything"
    );

    let _ = editor.update(Message::KeepEditing);
    assert!(!editor.state().expect("open").is_confirming_discard());
    let _ = editor.update(Message::Cancel);
    let _ = editor.update(Message::Discard);
    assert!(editor.dialog.is_none());
}

#[test]
fn the_cleartext_question_keeps_the_row_on_escape_and_enter_and_allowing_needs_focus() {
    let lab = folder("Lab", None);
    let (_dir, mut editor) = ready_editor(&lab);
    let _ = editor.update(Message::Edit(Edit::Kind(ProtocolKind::Ftp)));
    let stored = |editor: &SessionEditor| match editor
        .state()
        .expect("open")
        .form()
        .new_session_record()
        .protocol
    {
        ProtocolConfig::Ftp(config) => config.allow_cleartext_credential,
        other => panic!("ftp, got {other:?}"),
    };

    let asked = editor.update(Message::AskCleartext);
    assert!(editor.state().expect("open").is_confirming_cleartext());
    assert_eq!(asked.units(), 1, "the safe answer takes focus");
    {
        let mut ui = view(&editor);
        assert_eq!(
            names(&ui.send(&[press(Named::Escape, false)], None)),
            ["CleartextAnswered(false)"]
        );
        let mut ui = view(&editor);
        assert_eq!(names(&ui.tap(Named::Enter)), ["CleartextAnswered(false)"]);
        let mut ui = view(&editor);
        ui.focus(popup::focus_id(CLEARTEXT_POPUP));
        ui.tab();
        assert_eq!(names(&ui.tap(Named::Enter)), ["CleartextAnswered(true)"]);
    }

    let _ = editor.update(Message::CleartextAnswered(false));
    assert!(!editor.state().expect("open").is_confirming_cleartext());
    assert_eq!(stored(&editor), None, "cancel stores nothing");
    let _ = editor.update(Message::AskCleartext);
    let _ = editor.update(Message::CleartextAnswered(true));
    assert_eq!(stored(&editor), Some(true));
}

#[test]
fn a_loop_through_the_profile_offers_connect_directly_under_the_reason() {
    use transitus_core::model::{ConnectThroughOverrides, ProxyRef, SshProtocolProfile};
    use transitus_core::profiles::{ProfileStore, Profiles};

    let lab = folder("Lab", None);
    let mut s = ssh_session("S", lab.id, "s.example");
    if let ProtocolConfig::Ssh(config) = &mut s.protocol {
        config.proxy = Some(ProxyRef::http("proxy.example", 3128, None).into());
    }
    let (dir, store) = store_with(std::slice::from_ref(&lab), std::slice::from_ref(&s));
    let profile = SshProtocolProfile {
        connect_through: ConnectThroughOverrides {
            connect_through: Some(ProxyRef::Session(s.id).into()),
        },
        ..SshProtocolProfile::empty("Through S".to_owned())
    };
    ProfileStore::<SshProtocolProfile>::open(dir.path())
        .expect("open")
        .save(&profile)
        .expect("save");
    Profiles::<SshProtocolProfile>::open(dir.path())
        .expect("open")
        .set_default(Some(profile.id))
        .expect("default");
    let mut editor = SessionEditor::default();
    editor.set_data_dir(dir.path());
    let _load = editor.open_edit(s.id, Vec::new(), FieldPolicy::default(), None);
    loaded(&mut editor, &store, Some(s.id));
    let _ = editor.update(Message::Edit(Edit::Inherit(FieldId::Jump)));

    let _ = editor.update(Message::Save);
    assert!(editor.dialog.is_some(), "refused");
    let fix = strings::editor_connect_directly("S");
    let stops = view(&editor).focusables().len();
    let pressed = (1..=stops).any(|stop| {
        let mut ui = view(&editor);
        for _ in 0..stop {
            ui.tab();
        }
        names(&ui.tap(Named::Space)) == ["ConnectDirectly"]
    });
    assert!(pressed, "the fix button {fix:?} is a Tab stop");

    let _ = editor.update(Message::ConnectDirectly);
    let _ = editor.update(Message::Save);
    assert!(editor.dialog.is_none(), "saved and closed");
}

#[test]
fn a_failed_dialog_closes_with_enter_or_escape_and_starts_on_close() {
    let mut editor = SessionEditor::default();
    let _task = editor.open_new(None, Vec::new(), FieldPolicy::default(), None);
    assert!(matches!(
        editor.dialog.as_ref().map(|d| &d.state),
        Some(DialogState::Failed(_))
    ));
    assert_eq!(
        editor
            .dialog
            .as_ref()
            .expect("open")
            .initial_focus(&editor.ids)
            .units(),
        1
    );

    let mut ui = view(&editor);
    ui.focus(editor.ids.close.clone());
    assert_eq!(ui.focused(), Some(named(&editor.ids.close)));
    assert_eq!(names(&ui.tap(Named::Enter)), ["Cancel"]);
    let mut ui = view(&editor);
    assert_eq!(names(&ui.tap(Named::Enter)), ["Cancel"]);
    let mut ui = view(&editor);
    assert_eq!(
        names(&ui.send(&[press(Named::Escape, false)], None)),
        ["Cancel"]
    );
}

#[test]
fn a_loading_dialog_can_be_cancelled_and_has_nothing_to_focus_yet() {
    let lab = folder("Lab", None);
    let (dir, _store) = store_with(std::slice::from_ref(&lab), &[]);
    let mut editor = SessionEditor::default();
    editor.set_data_dir(dir.path());
    let _load = editor.open_new(None, Vec::new(), FieldPolicy::default(), None);
    let dialog = editor.dialog.as_ref().expect("open");
    assert!(matches!(dialog.state, DialogState::Loading));
    assert_eq!(dialog.initial_focus(&editor.ids).units(), 0);

    let mut ui = view(&editor);
    assert_eq!(
        names(&ui.send(&[press(Named::Escape, false)], None)),
        ["Cancel"]
    );
    assert!(ui.tap(Named::Enter).is_empty(), "no default while loading");
}

#[test]
fn tab_walks_the_tabs_the_fields_and_the_buttons_in_order() {
    let lab = folder("Lab", None);
    let (_dir, editor) = ready_editor(&lab);
    let mut ui = view(&editor);

    let order = ui.focusables();
    let ids: Vec<Option<String>> = order.iter().map(|(id, _)| id.clone()).collect();
    let name = ids
        .iter()
        .position(|id| *id == Some(named(&editor.ids.name)))
        .expect("the name field is focusable");
    assert!(name >= 2, "the two tab buttons come first: {ids:?}");
    assert_eq!(
        ids.last(),
        Some(&Some(named(&editor.ids.save))),
        "Save is last"
    );
    assert!(ids[ids.len() - 2].is_none(), "Cancel is just before it");

    // Tab reaches every one of them, in that order.
    let mut seen = Vec::new();
    for _ in 0..order.len() {
        ui.tab();
        seen.push(ui.focused_position().expect("something has focus"));
    }
    assert_eq!(seen, (0..order.len()).collect::<Vec<_>>());
}

/// A named key as the OS reports it, with the text it types.
fn typed_key(key: Named, text: &str) -> iced::Event {
    use iced::keyboard::{Event, Key, Location, Modifiers, key};

    let key = Key::Named(key);
    iced::Event::Keyboard(Event::KeyPressed {
        modified_key: key.clone(),
        key,
        physical_key: key::Physical::Unidentified(key::NativeCode::Unidentified),
        location: Location::Standard,
        modifiers: Modifiers::empty(),
        text: Some(text.into()),
        repeat: false,
    })
}

#[test]
fn tab_leaves_the_notes_box_and_enter_in_it_breaks_the_line_instead_of_saving() {
    let lab = folder("Lab", None);
    let (_dir, editor) = ready_editor(&lab);
    let mut ui = view(&editor);
    ui.focus(editor.ids.notes.clone());
    assert_eq!(ui.focused(), Some(named(&editor.ids.notes)));
    let notes = ui.focused_position().expect("the notes box has focus");

    let sent = ui.send(&[typed_key(Named::Tab, "\t")], None);
    assert!(sent.is_empty(), "no tab character is typed: {sent:?}");
    assert_eq!(ui.focused_position(), Some(notes + 1));
    assert_ne!(ui.focused(), Some(named(&editor.ids.notes)));

    let mut ui = view(&editor);
    ui.focus(editor.ids.notes.clone());
    let sent = ui.send(&[typed_key(Named::Enter, "\r")], None);
    assert_eq!(names(&sent), ["NotesAction(Edit(Enter))"], "not Save");
}

#[test]
fn the_notes_box_message_edits_the_form() {
    let lab = folder("Lab", None);
    let (_dir, mut editor) = ready_editor(&lab);

    let _ = editor.update(Message::NotesAction(
        iced::widget::text_editor::Action::Edit(iced::widget::text_editor::Edit::Insert('x')),
    ));

    let state = editor.state().expect("ready");
    assert_eq!(state.form().general().notes, "x");
    assert!(state.form().is_dirty());
}

#[test]
fn tab_reaches_the_terminal_choices_of_a_terminal_protocol_only() {
    let lab = folder("Lab", None);
    let (_dir, mut editor) = ready_editor(&lab);
    let ssh = view(&editor).focusables().len();
    let _ = editor.update(Message::Edit(Edit::Kind(ProtocolKind::Rdp)));
    let rdp = view(&editor).focusables().len();
    let _ = editor.update(Message::Edit(Edit::Kind(ProtocolKind::Telnet)));
    let telnet = view(&editor).focusables().len();
    let _ = editor.update(Message::Edit(Edit::Kind(ProtocolKind::Serial)));
    let serial = view(&editor).focusables().len();

    assert_eq!(
        ssh,
        rdp + 20,
        "the Terminal section header, profiles x4, logging, the input options x3, the cursor blink, the text blink, the scrollback, the word delimiters, the script read box and the six typography controls come after the connect-through choice"
    );
    assert_eq!(telnet, ssh + 1, "the terminal type in the Terminal section");
    assert_eq!(
        serial,
        ssh - 5,
        "no host, port, Connect through section or word delimiters, but the terminal rows"
    );

    let mut ui = view(&editor);
    let order = ui.focusables();
    let mut seen = Vec::new();
    for _ in 0..order.len() {
        ui.tab();
        seen.push(ui.focused_position().expect("something has focus"));
    }
    assert_eq!(seen, (0..order.len()).collect::<Vec<_>>());
}

#[test]
fn tab_reaches_every_field_of_each_connect_through_kind() {
    let lab = folder("Lab", None);
    let (_dir, mut editor) = ready_editor(&lab);
    let inherited = view(&editor).focusables().len();

    // (kind, controls below the choice): the filter (the picker has no session to offer here);
    // host, port, user, credential; and the SOCKS version as well. A chosen kind also has the
    // reset button.
    for (kind, extra) in [
        (JumpKind::Session, 1),
        (JumpKind::Http, 4),
        (JumpKind::Socks, 5),
    ] {
        let _ = editor.update(Message::Edit(Edit::JumpKind(kind)));
        let mut ui = view(&editor);
        let order = ui.focusables();
        assert_eq!(order.len(), inherited + 1 + extra, "{kind:?}");

        let mut seen = Vec::new();
        for _ in 0..order.len() {
            ui.tab();
            seen.push(ui.focused_position().expect("something has focus"));
        }
        assert_eq!(seen, (0..order.len()).collect::<Vec<_>>(), "{kind:?}");
    }
    let _ = editor.update(Message::Edit(Edit::JumpKind(JumpKind::Direct)));
    assert_eq!(view(&editor).focusables().len(), inherited + 1);
    let _ = editor.update(Message::Edit(Edit::Inherit(FieldId::Jump)));
    assert_eq!(view(&editor).focusables().len(), inherited);
}

#[test]
fn a_locked_connect_through_choice_shows_no_fields() {
    let lab = folder("Lab", None);
    let (dir, store) = store_with(std::slice::from_ref(&lab), &[]);
    let mut editor = SessionEditor::default();
    editor.set_data_dir(dir.path());
    let policy = FieldPolicy::locking([FieldId::Jump]);
    let _load = editor.open_new(Some(lab.id), Vec::new(), policy, None);
    loaded(&mut editor, &store, None);
    let locked = view(&editor).focusables().len();
    let _ = editor.update(Message::Edit(Edit::JumpKind(JumpKind::Http)));

    assert!(
        !editor.state().expect("ready").form().is_dirty(),
        "the locked choice refuses the edit"
    );
    assert_eq!(view(&editor).focusables().len(), locked);
    let (_dir, open) = ready_editor(&lab);
    assert_eq!(
        view(&open).focusables().len(),
        locked + 1,
        "only the choice itself differs"
    );
}

#[test]
fn the_jump_filter_narrows_the_picker_without_touching_the_session() {
    let lab = folder("Lab", None);
    let (_dir, mut editor) = ready_editor(&lab);
    let before = view(&editor).focusables().len();

    let _ = editor.update(Message::JumpFilter("bastion".to_owned()));

    let state = editor.state().expect("still open");
    assert_eq!(state.jump_filter(), "bastion");
    assert!(
        !state.form().is_dirty(),
        "the filter is not part of the session"
    );
    assert_eq!(view(&editor).focusables().len(), before);
}

#[test]
fn closing_gives_focus_back_to_what_had_it_before_the_dialog_opened() {
    let lab = folder("Lab", None);
    let (dir, store) = store_with(std::slice::from_ref(&lab), &[]);
    let mut editor = SessionEditor::default();
    editor.set_data_dir(dir.path());

    // Opening asks what has focus (and loads); opening again over it does not ask again.
    let first = editor.open_new(None, Vec::new(), FieldPolicy::default(), None);
    assert_eq!(first.units(), 2, "capture and load");
    let again = editor.open_new(None, Vec::new(), FieldPolicy::default(), None);
    assert_eq!(again.units(), 1, "load only");
    loaded(&mut editor, &store, None);

    // An answer with no dialog open is dropped.
    let mut closed = SessionEditor::default();
    let _ = closed.update(Message::Remembered(Id::new("tree-search")));
    assert!(closed.restore.pending().is_none());

    let _ = editor.update(Message::Remembered(Id::new("tree-search")));
    assert!(editor.restore.pending().is_some());
    let task = editor.update(Message::Cancel);
    assert!(editor.dialog.is_none());
    assert_eq!(task.units(), 1, "the remembered widget is focused again");
    assert!(editor.restore.pending().is_none(), "and only once");
}

fn rdp_editor(lab: &Folder, policy: FieldPolicy) -> (tempfile::TempDir, SessionEditor) {
    let (dir, store) = store_with(std::slice::from_ref(lab), &[]);
    let mut editor = SessionEditor::default();
    editor.set_data_dir(dir.path());
    let _load = editor.open_new(Some(lab.id), Vec::new(), policy, None);
    loaded(&mut editor, &store, None);
    let _ = editor.update(Message::Edit(Edit::Kind(ProtocolKind::Rdp)));
    let _ = editor.update(Message::Tab(Tab::Protocol(ProtocolKind::Rdp)));
    (dir, editor)
}

fn two_monitors() -> Vec<transitus_display::Monitor> {
    ["DP-1", "DP-2"]
        .into_iter()
        .enumerate()
        .map(|(index, name)| transitus_display::Monitor {
            name: name.to_owned(),
            x: 1920 * i32::try_from(index).expect("small"),
            y: 0,
            width: 1920,
            height: 1080,
            scale: 1.0,
            primary: index == 0,
        })
        .collect()
}

fn show_monitors(editor: &mut SessionEditor) {
    let Some(DialogState::Ready(state)) = editor.dialog.as_mut().map(|d| &mut d.state) else {
        panic!("ready");
    };
    state.set_monitors(two_monitors());
}

/// Every focusable control of the open tab is reached by Tab, in order.
fn tab_reaches_all(editor: &SessionEditor) -> usize {
    let mut ui = view(editor);
    let order = ui.focusables();
    let mut seen = Vec::new();
    for _ in 0..order.len() {
        ui.tab();
        seen.push(ui.focused_position().expect("something has focus"));
    }
    assert_eq!(seen, (0..order.len()).collect::<Vec<_>>());
    order.len()
}

#[test]
fn the_rdp_tab_is_reached_by_tab_with_its_new_controls() {
    let lab = folder("Lab", None);
    let (_dir, mut editor) = rdp_editor(&lab, FieldPolicy::default());
    let base = tab_reaches_all(&editor);

    // The monitors are listed once the dialog has them: the tab and the monitors choice.
    show_monitors(&mut editor);
    assert_eq!(tab_reaches_all(&editor), base + 2);
    let _ = editor.update(Message::Edit(Edit::Protocol(
        protocol_tabs::ProtocolEdit::Rdp(protocol_tabs::RdpEdit::Monitors(
            crate::rdp_session::monitor_picker::Message::OnMonitors(true),
        )),
    )));
    assert_eq!(
        tab_reaches_all(&editor),
        base + 2 + 2 + 1 + 1,
        "a check for each monitor, the span check and the reset button of the set row"
    );

    // The read-only check is disabled until a folder is typed.
    let before = tab_reaches_all(&editor);
    let _ = editor.update(Message::Edit(Edit::Protocol(
        protocol_tabs::ProtocolEdit::Rdp(protocol_tabs::RdpEdit::DriveFolder("/share".into())),
    )));
    assert_eq!(
        tab_reaches_all(&editor),
        before + 3,
        "the reset button of the set row, the read-only check is enabled and the warning's \
             acceptance appears"
    );
}

fn fake_readers() -> Vec<String> {
    vec!["Fake Reader 0".to_owned()]
}

#[test]
fn refreshing_the_readers_lists_them_again_for_this_dialog_only() {
    let lab = folder("Lab", None);
    let (_dir, mut editor) = rdp_editor(&lab, FieldPolicy::default());
    editor.readers = ReaderSource::new(fake_readers);
    let generation = editor.generation;
    assert_eq!(editor.update(Message::RefreshReaders).units(), 1);

    let listed = |editor: &SessionEditor| {
        editor
            .state()
            .expect("ready")
            .context()
            .smartcard_readers
            .clone()
    };
    let _ = editor.update(Message::ReadersListed {
        generation,
        readers: fake_readers(),
    });
    assert_eq!(listed(&editor), fake_readers());
    let _ = editor.update(Message::ReadersListed {
        generation: generation + 1,
        readers: Vec::new(),
    });
    assert_eq!(listed(&editor), fake_readers(), "an old dialog's answer");
    let _ = editor.update(Message::ReadersListed {
        generation,
        readers: Vec::new(),
    });
    assert!(listed(&editor).is_empty(), "an unplugged reader is gone");

    let mut loading = SessionEditor::default();
    loading.set_data_dir(std::path::Path::new("."));
    let _ = loading.open_new(None, Vec::new(), FieldPolicy::default(), None);
    assert_eq!(loading.update(Message::RefreshReaders).units(), 0);
}

#[test]
fn the_refresh_button_is_reached_and_pressed_from_the_keyboard() {
    let lab = folder("Lab", None);
    let (_dir, editor) = rdp_editor(&lab, FieldPolicy::default());
    let mut ui = view(&editor);
    let count = ui.focusables().len();
    let mut pressed = Vec::new();
    for _ in 0..count {
        ui.tab();
        pressed.extend(names(&ui.tap(Named::Enter)));
    }
    assert!(pressed.iter().any(|m| m == "RefreshReaders"), "{pressed:?}");

    // Locked by the administrator, the row is plain text: no reader list, no button.
    let (_dir, locked) = rdp_editor(&lab, FieldPolicy::locking([FieldId::RdpSmartCard]));
    assert_eq!(
        tab_reaches_all(&locked) + 2,
        count,
        "the reader list and the button"
    );
}

fn fake_card_keys(module: Option<&Path>) -> Result<Vec<CardKeyInfo>, String> {
    let token = module.map_or_else(String::new, |module| module.display().to_string());
    Ok(vec![CardKeyInfo {
        token,
        label: "PIV AUTH".to_owned(),
        id: "01".to_owned(),
        fingerprint: "SHA256:abcdefgh1234".to_owned(),
        algorithm: "ecdsa-sha2-nistp256".to_owned(),
    }])
}

fn card_keys(editor: &SessionEditor) -> KeyListing {
    editor
        .state()
        .expect("ready")
        .context()
        .smartcard_keys
        .clone()
}

#[test]
fn choosing_a_key_reads_the_cards_once_for_this_dialog_only() {
    let lab = folder("Lab", None);
    let (_dir, mut editor) = ready_editor(&lab);
    editor.card_keys = KeyLister::with(fake_card_keys);
    let generation = editor.generation;
    assert_eq!(card_keys(&editor), KeyListing::NotListed);

    assert_eq!(editor.update(Message::ListCardKeys).units(), 1);
    assert_eq!(card_keys(&editor), KeyListing::Listing);
    assert_eq!(
        editor.update(Message::ListCardKeys).units(),
        0,
        "already reading"
    );

    let keys = fake_card_keys(None);
    let _ = editor.update(Message::CardKeysListed {
        generation: generation + 1,
        result: keys.clone(),
    });
    assert_eq!(
        card_keys(&editor),
        KeyListing::Listing,
        "an old dialog's answer"
    );
    let _ = editor.update(Message::CardKeysListed {
        generation,
        result: keys.clone(),
    });
    assert_eq!(card_keys(&editor), KeyListing::of(keys));

    let _ = editor.update(Message::CardKeysListed {
        generation,
        result: Err("no card service".to_owned()),
    });
    assert_eq!(
        card_keys(&editor),
        KeyListing::Failed("no card service".to_owned())
    );
    assert_eq!(
        editor.update(Message::ListCardKeys).units(),
        1,
        "refresh after a failure"
    );

    let mut loading = SessionEditor::default();
    loading.set_data_dir(std::path::Path::new("."));
    let _ = loading.open_new(None, Vec::new(), FieldPolicy::default(), None);
    assert_eq!(loading.update(Message::ListCardKeys).units(), 0);
}

#[tokio::test]
async fn the_key_lister_reads_through_the_configured_module() {
    let lister = KeyLister::with(fake_card_keys);
    let module = PathBuf::from("/usr/lib/opensc-pkcs11.so");
    let keys = lister.list(Some(module.clone())).await.unwrap();
    assert_eq!(keys[0].token, module.display().to_string());
    assert_eq!(lister.list(None).await.unwrap()[0].token, "");
}

#[test]
fn a_listed_key_can_be_chosen_and_is_saved_with_the_session() {
    let lab = folder("Lab", None);
    let (dir, mut editor) = ready_editor(&lab);
    let generation = editor.generation;
    let _ = editor.update(Message::Edit(Edit::Name("card host".to_owned())));
    let _ = editor.update(Message::Edit(Edit::Host("10.0.0.7".to_owned())));
    let _ = editor.update(Message::CardKeysListed {
        generation,
        result: fake_card_keys(None),
    });
    let listing = card_keys(&editor);
    let KeyListing::Listed(keys) = &listing else {
        panic!("listed");
    };
    let offered = ssh_smartcard::choices(&listing, None);
    assert_eq!(offered.len(), 2, "any key, then the listed one");
    assert_eq!(offered[1].value, Some(keys[0].choice()));

    let id = editor.state().expect("ready").form().id();
    let _ = editor.update(Message::Edit(Edit::Protocol(
        protocol_tabs::ProtocolEdit::Ssh(protocol_tabs::SshEdit::SmartCardKey(
            offered[1].value.clone(),
        )),
    )));
    let _ = editor.update(Message::Save);

    let saved: Session = TypedStore::<Session>::open(dir.path(), 1)
        .expect("open")
        .load(id)
        .expect("saved")
        .into_value();
    let ProtocolConfig::Ssh(ssh) = saved.protocol else {
        panic!("ssh session");
    };
    assert_eq!(ssh.options.smartcard_key, Some(keys[0].choice().into()));
}

#[test]
fn the_choose_key_button_is_reached_and_pressed_from_the_keyboard() {
    let lab = folder("Lab", None);
    let (_dir, mut editor) = ready_editor(&lab);
    let _ = editor.update(Message::Tab(Tab::Protocol(ProtocolKind::Ssh)));
    let mut ui = view(&editor);
    let count = ui.focusables().len();
    let mut pressed = Vec::new();
    for _ in 0..count {
        ui.tab();
        pressed.extend(names(&ui.tap(Named::Enter)));
    }
    assert!(pressed.iter().any(|m| m == "ListCardKeys"), "{pressed:?}");
}

#[test]
fn a_locked_drive_refuses_the_read_only_choice_too() {
    let lab = folder("Lab", None);
    let read_only = |policy: FieldPolicy| {
        let (_dir, mut editor) = rdp_editor(&lab, policy);
        let _ = editor.update(Message::Edit(Edit::Protocol(
            protocol_tabs::ProtocolEdit::Rdp(protocol_tabs::RdpEdit::DriveReadOnly(true)),
        )));
        editor
            .state()
            .expect("ready")
            .form()
            .protocols()
            .rdp
            .drive
            .read_only
    };
    assert!(read_only(FieldPolicy::default()));
    assert!(!read_only(FieldPolicy::locking([FieldId::RdpDrive])));
}

#[test]
fn closing_with_nothing_remembered_focuses_nothing() {
    let lab = folder("Lab", None);
    let (_dir, mut editor) = ready_editor(&lab);
    assert_eq!(editor.update(Message::Cancel).units(), 0);
}

use iced::Rectangle;
use iced::advanced::widget::Operation;

use super::store::test_support::delete_session;
use crate::panels::focus_probe::Probe;

fn editors_in(dir: &tempfile::TempDir) -> SessionEditors {
    let mut editors = SessionEditors::default();
    editors.set_data_dir(dir.path());
    editors
}

/// Opens an editor for `target` in a new window and hands it what `store` holds; returns
/// the window and the editor's first focus request.
fn open_loaded(
    editors: &mut SessionEditors,
    store: &EditorStore,
    target: Target,
) -> (window::Id, Task<Message>) {
    open_loaded_for(editors, store, target, None)
}

/// [`open_loaded`] on behalf of the tab `origin`.
fn open_loaded_for(
    editors: &mut SessionEditors,
    store: &EditorStore,
    target: Target,
    origin: Option<TabId>,
) -> (window::Id, Task<Message>) {
    let window = window::Id::unique();
    let edit = match &target {
        Target::Edit(id) => Some(*id),
        Target::New(_) | Target::NewFrom(_) => None,
    };
    let _load = editors.open(
        window,
        target,
        origin,
        Vec::new(),
        FieldPolicy::default(),
        None,
    );
    assert_eq!(editors.update(window, Message::Shown).task.units(), 0);
    let generation = editors.editors[&window].generation;
    let result = Arc::new(store.load_data(edit, None));
    let updated = editors.update(window, Message::Loaded { generation, result });
    (window, updated.task)
}

fn ready(editors: &SessionEditors, window: window::Id) -> Option<&EditorState> {
    editors.editor(window).and_then(SessionEditor::state)
}

#[test]
fn each_editor_focuses_only_the_controls_of_its_own_window() {
    let lab = folder("Lab", None);
    let (dir, store) = store_with(std::slice::from_ref(&lab), &[]);
    let mut editors = editors_in(&dir);
    let (first, first_focus) = open_loaded(&mut editors, &store, Target::New(Some(lab.id)));
    let (second, second_focus) = open_loaded(&mut editors, &store, Target::New(Some(lab.id)));

    let theirs = editors.editors[&first].ids.clone();
    let ours = editors.editors[&second].ids.clone();
    for id in theirs.all() {
        assert!(!ours.all().contains(&id), "{id:?} is shared");
    }

    // Focus operations reach every window: the first editor's name focus finds nothing to
    // focus in the second window, and the second's finds its own name field.
    let mut other = Probe::new(editors.view(second, false));
    assert_eq!(other.apply(first_focus), 1);
    assert_eq!(other.focused(), None);
    let mut own = Probe::new(editors.view(second, false));
    assert_eq!(own.apply(second_focus), 1);
    assert_eq!(own.focused(), Some(named(&ours.name)));
}

#[test]
fn data_loaded_before_the_window_opened_is_focused_once_it_is_shown() {
    let lab = folder("Lab", None);
    let (dir, store) = store_with(std::slice::from_ref(&lab), &[]);
    let mut editors = editors_in(&dir);
    let window = window::Id::unique();
    let target = Target::New(Some(lab.id));
    let _load = editors.open(
        window,
        target,
        None,
        Vec::new(),
        FieldPolicy::default(),
        None,
    );
    let generation = editors.editors[&window].generation;
    let result = Arc::new(store.load_data(None, None));

    let loaded = editors.update(window, Message::Loaded { generation, result });
    assert_eq!(loaded.task.units(), 0, "no window to focus in yet");
    assert!(ready(&editors, window).is_some());

    let shown = editors.update(window, Message::Shown);
    let ids = editors.editors[&window].ids.clone();
    let mut ui = Probe::new(editors.view(window, false));
    assert_eq!(ui.apply(shown.task), 1);
    assert_eq!(ui.focused(), Some(named(&ids.name)));
}

#[test]
fn a_window_shown_while_loading_focuses_when_the_data_arrives() {
    let lab = folder("Lab", None);
    let (dir, store) = store_with(std::slice::from_ref(&lab), &[]);
    let mut editors = editors_in(&dir);
    let window = window::Id::unique();
    let target = Target::New(Some(lab.id));
    let _load = editors.open(
        window,
        target,
        None,
        Vec::new(),
        FieldPolicy::default(),
        None,
    );

    assert_eq!(
        editors.update(window, Message::Shown).task.units(),
        0,
        "nothing to focus while loading"
    );
    let generation = editors.editors[&window].generation;
    let result = Arc::new(store.load_data(None, None));
    let loaded = editors.update(window, Message::Loaded { generation, result });
    let ids = editors.editors[&window].ids.clone();
    let mut ui = Probe::new(editors.view(window, false));
    assert_eq!(ui.apply(loaded.task), 1);
    assert_eq!(ui.focused(), Some(named(&ids.name)));
}

#[test]
fn the_load_reads_the_vault_credentials_unless_the_manager_changed_them_meanwhile() {
    use transitus_core::logging::Secret;
    use transitus_vault::{EntryKind, MasterPasswordKek, Vault, VaultEntry};

    let lab = folder("Lab", None);
    let (dir, _store) = store_with(std::slice::from_ref(&lab), &[]);
    let vault_dir = tempfile::tempdir().expect("tempdir");
    let kek = MasterPasswordKek::for_tests(Secret::new("pass".to_owned())).expect("kek");
    let mut vault = Vault::create(vault_dir.path(), &kek).expect("vault");
    let mut entry = VaultEntry::new(EntryKind::Password(Secret::new("pw".to_owned())));
    entry.label = Some("prod".to_owned());
    vault.put_entry(&entry).expect("put");
    let lock = crate::session_lock::SessionLock::new(Some(vault));
    let read = |reader| {
        EditorLoad {
            dir: dir.path().to_owned(),
            edit: None,
            index: None,
            credentials: Some(reader),
            requested: Instant::now(),
        }
        .read()
    };

    let data = read(lock.credential_reader()).expect("load");
    assert_eq!(data.context.credentials, lock.credential_names());
    assert_eq!(data.context.credentials[0].label(), Some("prod"));

    let mut editors = editors_in(&dir);
    let window = window::Id::unique();
    let reader = Credentials::Read(lock.credential_reader());
    let _load = editors.open(
        window,
        Target::New(None),
        None,
        reader,
        FieldPolicy::default(),
        None,
    );
    let renamed = CredentialName::new(entry.id, Some("staging".to_owned()));
    editors.set_credentials(std::slice::from_ref(&renamed));
    let generation = editors.editors[&window].generation;
    let result = Arc::new(read(lock.credential_reader()));
    let _ = editors.update(window, Message::Loaded { generation, result });
    assert_eq!(
        ready(&editors, window)
            .expect("ready")
            .context()
            .credentials,
        [renamed],
        "the manager's newer list"
    );
}

#[test]
fn a_locked_vault_shows_a_stored_credential_by_id_alone_not_its_label_or_as_missing() {
    use super::general::credential_options;
    use transitus_core::logging::Secret;
    use transitus_vault::{EntryKind, MasterPasswordKek, Vault, VaultEntry};

    let lab = folder("Lab", None);
    let (dir, _store) = store_with(std::slice::from_ref(&lab), &[]);
    let vault_dir = tempfile::tempdir().expect("tempdir");
    let kek = MasterPasswordKek::for_tests(Secret::new("pass".to_owned())).expect("kek");
    let mut vault = Vault::create(vault_dir.path(), &kek).expect("vault");
    let mut entry = VaultEntry::new(EntryKind::Password(Secret::new("pw".to_owned())));
    entry.label = Some("prod".to_owned());
    vault.put_entry(&entry).expect("put");
    vault.lock();
    let lock = crate::session_lock::SessionLock::new(Some(vault));

    let data = EditorLoad {
        dir: dir.path().to_owned(),
        edit: None,
        index: None,
        credentials: Some(lock.credential_reader()),
        requested: Instant::now(),
    }
    .read()
    .expect("load");

    let options = credential_options(&data.context, Some(entry.id));
    let shown = options
        .iter()
        .find(|choice| choice.value == Some(entry.id))
        .expect("the stored credential stays offered");
    assert_eq!(shown.label, strings::credential_label(entry.id));
    assert!(!shown.label.contains("prod"), "the label is encrypted");
    assert_eq!(
        options.iter().filter(|c| c.value == Some(entry.id)).count(),
        1,
        "no second 'not in the vault' entry"
    );
}

#[test]
fn an_rdp_form_lists_the_readers_once_and_other_forms_never_ask() {
    let lab = folder("Lab", None);
    let rdp = Session {
        protocol: protocol_tabs::blank_config(ProtocolKind::Rdp),
        ..ssh_session("desk", lab.id, "desk")
    };
    let sw = ssh_session("sw", lab.id, "h");
    let (dir, store) = store_with(std::slice::from_ref(&lab), &[rdp.clone(), sw.clone()]);
    let mut editors = editors_in(&dir);
    let asked = |editors: &SessionEditors, window| {
        editors.editors[&window]
            .dialog
            .as_ref()
            .expect("open")
            .readers_asked
    };

    let (desk, task) = open_loaded(&mut editors, &store, Target::Edit(rdp.id));
    assert!(asked(&editors, desk), "listed after the load");
    assert_eq!(task.units(), 2, "the name focus and the reader listing");
    let again = editors.update(desk, Message::Edit(Edit::Name("desk 2".to_owned())));
    assert_eq!(again.task.units(), 0, "listed once");
    assert_eq!(
        editors.update(desk, Message::RefreshReaders).task.units(),
        1,
        "the refresh button still lists again"
    );

    let (ssh, task) = open_loaded(&mut editors, &store, Target::Edit(sw.id));
    assert!(!asked(&editors, ssh), "no PC/SC call for an SSH form");
    assert_eq!(task.units(), 1, "the name focus only");

    let (new, _) = open_loaded(&mut editors, &store, Target::New(None));
    assert!(!asked(&editors, new));
    let switched = editors.update(new, Message::Edit(Edit::Kind(ProtocolKind::Rdp)));
    assert!(asked(&editors, new), "a form switched to RDP lists them");
    assert_eq!(switched.task.units(), 1);
}

#[test]
fn a_saved_session_has_one_editor_and_every_new_session_its_own() {
    let lab = folder("Lab", None);
    let sw = ssh_session("sw", lab.id, "h");
    let (dir, store) = store_with(std::slice::from_ref(&lab), std::slice::from_ref(&sw));
    let mut editors = editors_in(&dir);

    let (edit, _) = open_loaded(&mut editors, &store, Target::Edit(sw.id));
    let (new_a, _) = open_loaded(&mut editors, &store, Target::New(None));
    let (new_b, _) = open_loaded(&mut editors, &store, Target::New(None));

    assert_eq!(editors.window_for(sw.id), Some(edit));
    assert_eq!(editors.session_of(edit), Some(sw.id));
    assert_eq!(editors.session_of(new_a), None);
    assert_ne!(new_a, new_b);
    assert_eq!(editors.len(), 3);
    assert_eq!(editors.window_for(SessionId::random()), None);

    editors.retain_open(|window| window != edit);
    assert_eq!(
        editors.window_for(sw.id),
        None,
        "a vanished window is forgotten"
    );
    assert_eq!(editors.len(), 2);
}

#[test]
fn save_cancel_and_discard_close_the_editor_and_drop_its_state() {
    let lab = folder("Lab", None);
    let (dir, store) = store_with(std::slice::from_ref(&lab), &[]);
    let mut editors = editors_in(&dir);

    let (saved, _) = open_loaded(&mut editors, &store, Target::New(Some(lab.id)));
    for edit in [
        Edit::Name("core".to_owned()),
        Edit::Host("10.0.0.1".to_owned()),
    ] {
        assert!(!editors.update(saved, Message::Edit(edit)).closed);
    }
    assert!(editors.update(saved, Message::Save).closed);
    assert!(!editors.is_open(saved));

    let (cancelled, _) = open_loaded(&mut editors, &store, Target::New(Some(lab.id)));
    assert!(editors.update(cancelled, Message::Cancel).closed);

    let (discarded, _) = open_loaded(&mut editors, &store, Target::New(Some(lab.id)));
    let _ = editors.update(discarded, Message::Edit(Edit::Name("draft".to_owned())));
    assert!(
        !editors.update(discarded, Message::Cancel).closed,
        "asks first"
    );
    assert!(editors.update(discarded, Message::Discard).closed);

    assert!(editors.is_empty());
    assert!(
        !editors.update(saved, Message::Save).closed,
        "a late message for a closed window does nothing"
    );
}

#[test]
fn saving_a_session_deleted_meanwhile_shows_it_gone_and_stays_open() {
    let lab = folder("Lab", None);
    let sw = ssh_session("sw", lab.id, "h");
    let (dir, store) = store_with(std::slice::from_ref(&lab), std::slice::from_ref(&sw));
    let mut editors = editors_in(&dir);
    let (window, _) = open_loaded(&mut editors, &store, Target::Edit(sw.id));
    let _ = editors.update(window, Message::Edit(Edit::Name("renamed".to_owned())));
    delete_session(&store, sw.id);

    assert!(!editors.update(window, Message::Save).closed);

    let gone = strings::editor_error(&EditorError::Gone);
    assert_eq!(
        ready(&editors, window).and_then(|state| state.save_error()),
        Some(gone.as_str())
    );
}

#[test]
fn the_close_button_closes_a_clean_editor_and_keeps_asking_on_a_dirty_one() {
    let lab = folder("Lab", None);
    let (dir, store) = store_with(std::slice::from_ref(&lab), &[]);
    let mut editors = editors_in(&dir);

    let (clean, _) = open_loaded(&mut editors, &store, Target::New(None));
    assert!(editors.update(clean, Message::CloseRequested).closed);
    let loading = window::Id::unique();
    let _load = editors.open(
        loading,
        Target::New(None),
        None,
        Vec::new(),
        FieldPolicy::default(),
        None,
    );
    assert!(editors.update(loading, Message::CloseRequested).closed);

    let (dirty, _) = open_loaded(&mut editors, &store, Target::New(None));
    let _ = editors.update(dirty, Message::Edit(Edit::Name("draft".to_owned())));
    let asked = editors.update(dirty, Message::CloseRequested);
    assert!(!asked.closed);
    assert_eq!(asked.task.units(), 1, "the safe answer takes focus");
    let confirming = |editors: &SessionEditors| {
        ready(editors, dirty).is_some_and(|state| state.is_confirming_discard())
    };
    assert!(confirming(&editors));
    assert!(
        !editors.update(dirty, Message::CloseRequested).closed,
        "a second press keeps asking"
    );
    assert!(confirming(&editors));
    assert!(editors.update(dirty, Message::Discard).closed);

    // A window without an editor can always be closed.
    assert!(
        editors
            .update(window::Id::unique(), Message::CloseRequested)
            .closed
    );
    assert!(!editors.update(window::Id::unique(), Message::Cancel).closed);
}

#[test]
fn a_deleted_session_drops_its_editor_and_names_it() {
    let lab = folder("Lab", None);
    let sw = ssh_session("sw", lab.id, "h");
    let (dir, store) = store_with(std::slice::from_ref(&lab), std::slice::from_ref(&sw));
    let mut editors = editors_in(&dir);
    let (edit, _) = open_loaded(&mut editors, &store, Target::Edit(sw.id));
    let (new, _) = open_loaded(&mut editors, &store, Target::New(None));

    assert_eq!(
        editors.session_deleted(sw.id),
        vec![Deleted {
            window: edit,
            name: Some("sw".to_owned()),
        }]
    );
    assert!(!editors.is_open(edit));
    assert!(editors.is_open(new));
    assert!(editors.session_deleted(sw.id).is_empty());
}

#[test]
fn the_window_title_says_what_is_edited_and_names_the_session_once_read() {
    let lab = folder("Lab", None);
    let sw = ssh_session("sw", lab.id, "h");
    let (dir, store) = store_with(std::slice::from_ref(&lab), std::slice::from_ref(&sw));
    let mut editors = editors_in(&dir);
    let window = window::Id::unique();
    let _load = editors.open(
        window,
        Target::Edit(sw.id),
        None,
        Vec::new(),
        FieldPolicy::default(),
        None,
    );
    assert_eq!(
        editors.title(window),
        format!("{} - {}", strings::EDITOR_TITLE_EDIT, strings::APP_NAME)
    );

    let generation = editors.editors[&window].generation;
    let result = Arc::new(store.load_data(Some(sw.id), None));
    let _ = editors.update(window, Message::Loaded { generation, result });
    let _ = editors.update(window, Message::Edit(Edit::Name("typing".to_owned())));
    assert_eq!(
        editors.title(window),
        format!(
            "sw - {} - {}",
            strings::EDITOR_TITLE_EDIT,
            strings::APP_NAME
        )
    );

    let (new, _) = open_loaded(&mut editors, &store, Target::New(None));
    assert_eq!(
        editors.title(new),
        format!("{} - {}", strings::EDITOR_TITLE_NEW, strings::APP_NAME)
    );
}

#[test]
fn changed_credentials_reach_every_open_editor() {
    let lab = folder("Lab", None);
    let (dir, store) = store_with(std::slice::from_ref(&lab), &[]);
    let mut editors = editors_in(&dir);
    let (first, _) = open_loaded(&mut editors, &store, Target::New(None));
    let (second, _) = open_loaded(&mut editors, &store, Target::New(None));
    let credential = CredentialName::new(
        transitus_core::model::CredentialRef::random(),
        Some("prod".to_owned()),
    );

    editors.set_credentials(std::slice::from_ref(&credential));

    for window in [first, second] {
        let state = ready(&editors, window).expect("ready");
        assert_eq!(state.context().credentials, vec![credential.clone()]);
    }
}

fn shift_tab() -> iced::Event {
    use iced::keyboard::{self, Location, Modifiers, key};
    let key = keyboard::Key::Named(Named::Tab);
    iced::Event::Keyboard(keyboard::Event::KeyPressed {
        modified_key: key.clone(),
        key,
        physical_key: key::Physical::Unidentified(key::NativeCode::Unidentified),
        location: Location::Standard,
        modifiers: Modifiers::SHIFT,
        text: None,
        repeat: false,
    })
}

#[test]
fn tab_and_shift_tab_move_focus_inside_the_window_without_the_apps_help() {
    let lab = folder("Lab", None);
    let (_dir, editor) = ready_editor(&lab);
    let mut ui = view(&editor);
    assert_eq!(ui.focused_position(), None);

    assert!(ui.send(&[press(Named::Tab, false)], None).is_empty());
    assert_eq!(ui.focused_position(), Some(0), "the first tab button");
    let _ = ui.send(&[press(Named::Tab, false)], None);
    assert_eq!(ui.focused_position(), Some(1));
    let _ = ui.send(&[shift_tab()], None);
    assert_eq!(ui.focused_position(), Some(0));
}

/// Every text a view shows, in tree order.
struct Texts(Vec<String>);

impl Operation for Texts {
    fn text(&mut self, _: Option<&Id>, _: Rectangle, text: &str) {
        self.0.push(text.to_owned());
    }

    fn traverse(&mut self, operate: &mut dyn FnMut(&mut dyn Operation)) {
        operate(self);
    }
}

fn texts(view: Element<'_, Message>) -> Vec<String> {
    let mut texts = Texts(Vec::new());
    Probe::new(view).operate(&mut texts);
    texts.0
}

#[test]
fn the_open_tabs_note_shows_only_while_the_session_has_tabs() {
    let lab = folder("Lab", None);
    let (_dir, editor) = ready_editor(&lab);
    let note = strings::SESSION_PROPERTIES_LIVE_TABS.to_owned();

    assert!(texts(editor.view(true)).contains(&note));
    assert!(!texts(editor.view(false)).contains(&note));
}

fn search(editor: &mut SessionEditor, query: &str) {
    let _ = editor.update(Message::FieldSearch(query.to_owned()));
}

#[test]
fn a_search_shows_only_the_rows_that_match_and_an_empty_one_shows_all() {
    let lab = folder("Lab", None);
    let (_dir, mut editor) = ready_editor(&lab);
    let name = strings::EDITOR_LABEL_NAME.to_owned();
    let keepalive = strings::EDITOR_LABEL_KEEPALIVE_PROFILE.to_owned();
    let everything = texts(editor.view(false));
    assert!(everything.contains(&name) && everything.contains(&keepalive));

    search(&mut editor, "keepalive");
    let narrowed = texts(editor.view(false));
    assert!(narrowed.contains(&keepalive));
    assert!(!narrowed.contains(&name), "a row without a match is hidden");

    search(&mut editor, "");
    assert_eq!(texts(editor.view(false)), everything);
}

#[test]
fn a_search_finds_a_row_by_the_text_typed_into_it() {
    let lab = folder("Lab", None);
    let (_dir, mut editor) = ready_editor(&lab);
    let _ = editor.update(Message::Edit(Edit::Host("bastion.example".to_owned())));

    search(&mut editor, "bastion");

    let shown = texts(editor.view(false));
    assert!(shown.contains(&strings::EDITOR_LABEL_HOST.to_owned()));
    assert!(!shown.contains(&strings::EDITOR_LABEL_NAME.to_owned()));
}

#[test]
fn a_search_is_not_an_edit() {
    let lab = folder("Lab", None);
    let (_dir, mut editor) = ready_editor(&lab);
    let before = editor.is_dirty();

    search(&mut editor, "keepalive");

    assert_eq!(editor.is_dirty(), before);
    assert!(editor.state().expect("ready").search().is_active());
}

#[test]
fn every_tab_label_counts_its_matches() {
    let lab = folder("Lab", None);
    let (_dir, mut editor) = ready_editor(&lab);
    search(&mut editor, "keepalive");
    let state = editor.state().expect("ready");
    let counts = editor_counts(state, &editor.ids, true).expect("searching");
    let general = counts.of(Tab::General);
    assert!(general > 0, "the Terminal group has the keepalive profile");

    let shown = texts(editor.view(false));
    assert!(shown.contains(&format!("{} ({general})", strings::EDITOR_TAB_GENERAL)));
    assert!(shown.contains(&format!("{} (0)", strings::EDITOR_TAB_TAGS)));
}

#[test]
fn the_view_moves_to_the_first_tab_with_a_match() {
    let lab = folder("Lab", None);
    let (_dir, mut editor) = ready_editor(&lab);
    assert_eq!(editor.state().expect("ready").tab(), Tab::General);

    // Only the SSH tab has a row about the agent.
    search(&mut editor, "agent");

    let state = editor.state().expect("ready");
    assert!(matches!(state.tab(), Tab::Protocol(_)));
    assert!(texts(editor.view(false)).contains(&strings::EDITOR_AGENT_FORWARDING_CHECK.to_owned()));
}

#[test]
fn the_tags_tab_matches_on_tag_text() {
    let lab = folder("Lab", None);
    let (_dir, mut editor) = ready_editor(&lab);
    for tag in ["production", "staging"] {
        let _ = editor.update(Message::Edit(Edit::Tags(ListEdit::Input(tag.to_owned()))));
        let _ = editor.update(Message::Edit(Edit::Tags(ListEdit::Add)));
    }

    search(&mut editor, "produc");

    let state = editor.state().expect("ready");
    let counts = editor_counts(state, &editor.ids, true).expect("searching");
    assert_eq!(counts.of(Tab::Tags), 1);
    assert_eq!(state.tab(), Tab::Tags, "no other tab matches");
    let shown = texts(editor.view(false));
    assert!(shown.contains(&"production".to_owned()));
    assert!(!shown.contains(&"staging".to_owned()));
}

#[test]
fn ctrl_f_asks_for_the_search_box_and_escape_clears_before_it_cancels() {
    use iced::keyboard::Modifiers;

    let lab = folder("Lab", None);
    let (_dir, mut editor) = ready_editor(&lab);
    let sent = view(&editor).send(&[letter("f", Modifiers::CTRL)], None);
    assert_eq!(names(&sent), ["FocusFieldSearch"]);

    search(&mut editor, "keepalive");
    let sent = view(&editor).tap(Named::Escape);
    assert_eq!(names(&sent), ["FieldSearchCleared"]);
    apply(&mut editor, sent);
    assert!(!editor.state().expect("ready").search().is_active());

    let sent = view(&editor).tap(Named::Escape);
    assert_eq!(names(&sent), ["Cancel"]);
}

fn quick_ssh() -> Session {
    crate::panels::session_tree::QuickConnect {
        protocol: crate::panels::session_tree::QuickProtocol::Ssh,
        username: Some("ops".to_owned()),
        host: "box.example".to_owned(),
        port: 2222,
        port_typed: true,
    }
    .to_saved_session()
    .expect("a session")
}

fn saved_count(store: &EditorStore) -> usize {
    store
        .load_data(None, None)
        .expect("load")
        .context
        .sessions
        .len()
}

#[test]
fn a_form_opened_from_a_session_starts_as_it_and_saves_a_new_record() {
    let (dir, store) = store_with(&[], &[]);
    let mut editors = editors_in(&dir);
    let prefill = quick_ssh();
    let (window, _) = open_loaded(
        &mut editors,
        &store,
        Target::NewFrom(Box::new(prefill.clone())),
    );

    let state = ready(&editors, window).expect("ready");
    let form = state.form();
    assert!(form.is_new());
    assert_eq!(form.id(), prefill.id);
    assert!(!form.is_dirty(), "nothing was typed yet");
    assert_eq!(form.general().name, "ops@box.example:2222");
    assert_eq!(form.general().host, "box.example");
    assert_eq!(form.general().folder, None);
    let record = form.new_session_record();
    let ProtocolConfig::Ssh(ssh) = &record.protocol else {
        panic!("an SSH session");
    };
    assert_eq!(ssh.port, Some(2222));
    assert_eq!(ssh.username.as_deref(), Some("ops"));
    assert_eq!(
        ssh.credential,
        Some(transitus_core::model::CredentialChoice::None)
    );
    assert_eq!(saved_count(&store), 0, "nothing is saved before Save");

    assert!(editors.update(window, Message::Save).closed);
    assert_eq!(saved_count(&store), 1);
    let saved = store.load_data(None, None).expect("load").context.sessions;
    assert_eq!(saved[0].id, prefill.id);
    assert_eq!(saved[0].name, "ops@box.example:2222");
}

#[test]
fn cancelling_a_prefilled_editor_saves_and_reports_nothing() {
    let (dir, store) = store_with(&[], &[]);
    let mut editors = editors_in(&dir);
    let (window, _) = open_loaded_for(
        &mut editors,
        &store,
        Target::NewFrom(Box::new(quick_ssh())),
        Some(TabId::test(7)),
    );

    let updated = editors.update(window, Message::Cancel);

    assert!(updated.closed);
    assert_eq!(updated.saved, None);
    assert_eq!(saved_count(&store), 0);
}

#[test]
fn saving_reports_the_new_session_and_the_tab_the_editor_was_opened_for() {
    let (dir, store) = store_with(&[], &[]);
    let mut editors = editors_in(&dir);
    let prefill = quick_ssh();
    let (window, _) = open_loaded_for(
        &mut editors,
        &store,
        Target::NewFrom(Box::new(prefill.clone())),
        Some(TabId::test(7)),
    );
    editors.update(window, Message::Edit(Edit::Name("router".to_owned())));

    let updated = editors.update(window, Message::Save);

    assert_eq!(
        updated.saved,
        Some(Saved {
            session: prefill.id,
            name: "router".to_owned(),
            origin: Some(TabId::test(7)),
        })
    );
    assert!(updated.closed);
}

#[test]
fn only_a_prefilled_editor_warns_about_a_saved_session_to_the_same_place() {
    let lab = folder("Lab", None);
    let mut twin = ssh_session("twin", lab.id, "BOX.example");
    if let ProtocolConfig::Ssh(ssh) = &mut twin.protocol {
        ssh.port = Some(2222);
        ssh.username = Some("ops".to_owned());
    }
    let (dir, store) = store_with(std::slice::from_ref(&lab), std::slice::from_ref(&twin));
    let mut editors = editors_in(&dir);

    let (prefilled, _) = open_loaded(&mut editors, &store, Target::NewFrom(Box::new(quick_ssh())));
    let (blank, _) = open_loaded(&mut editors, &store, Target::New(None));

    let state = ready(&editors, prefilled).expect("ready");
    assert_eq!(state.duplicate().map(|found| found.id), Some(twin.id));
    editors.update(prefilled, Message::Edit(Edit::Port("2200".to_owned())));
    assert!(
        ready(&editors, prefilled)
            .expect("ready")
            .duplicate()
            .is_none()
    );
    for edit in [
        Edit::Host("box.example".to_owned()),
        Edit::Port("2222".to_owned()),
    ] {
        editors.update(blank, Message::Edit(edit));
    }
    assert!(ready(&editors, blank).expect("ready").duplicate().is_none());
}

#[test]
fn a_blocked_save_marks_each_tab_with_its_error_count() {
    let lab = folder("Lab", None);
    let (dir, store) = store_with(std::slice::from_ref(&lab), &[]);
    let mut editor = SessionEditor::default();
    editor.set_data_dir(dir.path());
    let _load = editor.open_new(Some(lab.id), Vec::new(), FieldPolicy::default(), None);
    loaded(&mut editor, &store, None);

    let _ = editor.update(Message::Save);

    let shown = texts(editor.view(false));
    assert!(
        shown.contains(&"General (2 errors)".to_owned()),
        "{shown:?}"
    );
    assert!(shown.contains(&"SSH".to_owned()), "{shown:?}");
}

#[test]
fn no_tab_is_marked_before_the_first_save() {
    let lab = folder("Lab", None);
    let (_dir, store) = store_with(std::slice::from_ref(&lab), &[]);
    let mut editor = SessionEditor::default();
    let _load = editor.open_new(Some(lab.id), Vec::new(), FieldPolicy::default(), None);
    loaded(&mut editor, &store, None);

    let shown = texts(editor.view(false));

    assert!(shown.contains(&"General".to_owned()), "{shown:?}");
    assert!(
        !shown
            .iter()
            .any(|text| text.contains("error)") || text.contains("errors)"))
    );
}
