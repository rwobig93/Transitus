//! The local shell protocol in the session editor: what the picker offers, the switch that
//! typing `localhost` makes in a new session, and what the General tab shows for it.

use iced::advanced::widget::{Id, Operation};
use iced::{Element, Rectangle};
use transitus_core::model::{FolderId, ProtocolConfig, SessionId};
use transitus_core::settings::LockedFields;
use transitus_term::session_log::SessionLogPolicy;

use super::fields::FieldView;
use super::form::{Edit, EditorMode, FieldId, FieldPolicy, SessionForm, blank_record};
use super::general::{protocol_choices, view};
use super::protocol_tabs::ProtocolKind;
use super::state::{EditorState, Tab};
use super::store::test_support::{folder, ssh_session};
use super::store::{EditorContext, References};
use super::{EditorIds, Message};
use crate::panels::focus_probe::Probe;
use crate::settings_screen::RowState;
use crate::strings;

struct Refs;

impl References for Refs {
    fn has_folder(&self, _: FolderId) -> bool {
        true
    }
    fn has_session(&self, _: SessionId) -> bool {
        false
    }
}

fn local_shells_off() -> FieldPolicy {
    FieldPolicy::from_settings(
        &LockedFields {
            local_shell_sessions: true,
            ..LockedFields::default()
        },
        SessionLogPolicy::unrestricted(),
    )
}

fn new_form() -> SessionForm {
    SessionForm::new_session(None, FieldPolicy::default())
}

fn type_host(form: &mut SessionForm, host: &str) {
    form.edit(Edit::Host(host.to_owned())).expect("host");
    form.commit_host();
}

/// Types a host one key at a time, as the host field reports it, without committing.
fn type_keys(form: &mut SessionForm, host: &str) {
    let mut typed = String::new();
    for key in host.chars() {
        typed.push(key);
        form.edit(Edit::Host(typed.clone())).expect("host");
    }
}

struct Texts(Vec<String>);

impl Operation for Texts {
    fn text(&mut self, _: Option<&Id>, _: Rectangle, text: &str) {
        self.0.push(text.to_owned());
    }

    fn traverse(&mut self, operate: &mut dyn FnMut(&mut dyn Operation)) {
        operate(self);
    }
}

fn general_view<'a>(form: &SessionForm, context: &EditorContext) -> Element<'a, Message> {
    view(
        &FieldView::new(form, &[]),
        context,
        "",
        &EditorIds::default(),
        None,
    )
}

fn texts(form: &SessionForm, context: &EditorContext) -> Vec<String> {
    let mut texts = Texts(Vec::new());
    Probe::new(general_view(form, context)).operate(&mut texts);
    texts.0
}

fn shell_context() -> EditorContext {
    EditorContext {
        shell: "pwsh".to_owned(),
        ..EditorContext::default()
    }
}

#[test]
fn local_shell_is_offered_after_the_terminal_protocols_and_before_rdp() {
    let kinds: Vec<_> = protocol_choices(ProtocolKind::Ssh, true)
        .into_iter()
        .map(|choice| choice.value)
        .collect();

    assert_eq!(
        kinds,
        [
            ProtocolKind::Ssh,
            ProtocolKind::Telnet,
            ProtocolKind::Serial,
            ProtocolKind::LocalShell,
            ProtocolKind::Rdp,
            ProtocolKind::Vnc,
            ProtocolKind::Sftp,
            ProtocolKind::Scp,
            ProtocolKind::Ftp,
        ]
    );
}

#[test]
fn the_picker_leaves_local_shell_out_when_the_administrator_turned_it_off() {
    let offered = |current| {
        protocol_choices(current, false)
            .into_iter()
            .any(|choice| choice.value == ProtocolKind::LocalShell)
    };

    assert!(!offered(ProtocolKind::Ssh));
    assert!(
        offered(ProtocolKind::LocalShell),
        "an existing one shows its kind"
    );
}

#[test]
fn picking_local_shell_saves_a_local_shell_session_without_a_host() {
    let mut form = new_form();
    form.edit(Edit::Name("shell".to_owned())).expect("name");
    form.edit(Edit::Kind(ProtocolKind::LocalShell))
        .expect("kind");

    assert!(
        form.validate(&Refs).is_empty(),
        "{:?}",
        form.validate(&Refs)
    );
    let session = form.new_session_record();
    assert_eq!(
        session.protocol,
        ProtocolConfig::LocalShell(Default::default())
    );
    assert_eq!(session.name, "shell");
}

#[test]
fn the_general_tab_of_a_local_shell_shows_target_and_shell_instead_of_the_network_rows() {
    let mut form = new_form();
    form.edit(Edit::Kind(ProtocolKind::LocalShell))
        .expect("kind");

    let shown = texts(&form, &shell_context());

    for hidden in [
        strings::EDITOR_LABEL_HOST,
        strings::EDITOR_LABEL_PORT,
        strings::EDITOR_LABEL_CREDENTIAL,
        strings::EDITOR_LABEL_JUMP,
        strings::EDITOR_MANAGE_CREDENTIALS,
        strings::EDITOR_LABEL_KEEPALIVE_PROFILE,
    ] {
        assert!(!shown.contains(&hidden.to_owned()), "{hidden}: {shown:?}");
    }
    for visible in [
        strings::EDITOR_LABEL_TARGET,
        strings::EDITOR_LOCAL_TARGET,
        strings::EDITOR_LABEL_SHELL,
        "pwsh",
        strings::EDITOR_SECTION_TERMINAL,
        strings::EDITOR_GROUP_TAB_TITLE,
    ] {
        assert!(shown.contains(&visible.to_owned()), "{visible}: {shown:?}");
    }
}

#[test]
fn the_general_tab_has_sections_with_the_tab_text_as_a_group() {
    use crate::widgets::annotated::probe::collect;
    use crate::widgets::ui::Part;

    let mut form = new_form();
    form.edit(Edit::Kind(ProtocolKind::LocalShell))
        .expect("kind");

    let parts = collect::<Part, _>(general_view(&form, &shell_context()));

    for section in [
        strings::EDITOR_SECTION_GENERAL,
        strings::EDITOR_SECTION_APPEARANCE,
        strings::EDITOR_SECTION_TERMINAL,
    ] {
        assert!(
            parts.contains(&Part::Collapsible(section.to_owned(), true)),
            "{section}: {parts:?}"
        );
    }
    assert!(parts.contains(&Part::SectionTitle(
        strings::EDITOR_GROUP_TAB_TITLE.to_owned()
    )));
}

#[test]
fn a_local_shell_has_no_protocol_tab() {
    assert_eq!(
        Tab::strip(ProtocolKind::LocalShell),
        [Tab::General, Tab::Tags]
    );
    assert_eq!(
        Tab::strip(ProtocolKind::Ssh),
        [Tab::General, Tab::Protocol(ProtocolKind::Ssh), Tab::Tags]
    );

    let mut state = EditorState::new(new_form(), EditorContext::default());
    state.select_tab(Tab::Protocol(ProtocolKind::Ssh));
    state.edit(Edit::Kind(ProtocolKind::LocalShell));
    assert_eq!(state.tabs(), [Tab::General, Tab::Tags]);
    assert_eq!(
        state.tab(),
        Tab::General,
        "the protocol tab left with the kind"
    );
}

#[test]
fn committing_localhost_in_a_fresh_form_switches_to_local_shell_and_says_so() {
    let mut form = new_form();

    type_keys(&mut form, "localhost");
    assert_eq!(
        form.kind(),
        ProtocolKind::Ssh,
        "typing alone does not switch"
    );
    assert!(form.commit_host());

    assert_eq!(form.kind(), ProtocolKind::LocalShell);
    assert!(form.switched_to_local());
    assert!(
        texts(&form, &shell_context())
            .contains(&strings::EDITOR_SWITCHED_TO_LOCAL_SHELL.to_owned())
    );

    form.edit(Edit::Name("x".to_owned())).expect("name");
    assert!(!form.switched_to_local(), "the next edit clears the hint");
    assert_eq!(form.kind(), ProtocolKind::LocalShell);
}

#[test]
fn typing_a_host_that_starts_with_localhost_keeps_ssh_and_the_host_row() {
    for host in ["localhost2", "localhost.example.com"] {
        let mut form = new_form();

        type_keys(&mut form, host);
        assert!(!form.commit_host(), "{host}");

        assert_eq!(form.kind(), ProtocolKind::Ssh, "{host}");
        assert_eq!(form.general().host, host);
        assert!(!form.switched_to_local());
        assert!(texts(&form, &shell_context()).contains(&strings::EDITOR_LABEL_HOST.to_owned()));
    }
}

#[test]
fn a_localhost_draft_is_not_committed_until_asked_and_the_host_row_stays_meanwhile() {
    let mut form = new_form();
    type_keys(&mut form, "localhost");

    assert!(form.switches_to_local());
    assert!(texts(&form, &shell_context()).contains(&strings::EDITOR_LABEL_HOST.to_owned()));

    form.edit(Edit::Host("localhost2".to_owned()))
        .expect("host");
    assert!(
        !form.switches_to_local(),
        "the longer host is not localhost"
    );
    assert!(!form.commit_host());
    assert_eq!(form.kind(), ProtocolKind::Ssh);
}

#[test]
fn a_committed_switch_happens_once() {
    let mut form = new_form();
    type_keys(&mut form, "localhost");

    assert!(form.commit_host());
    assert!(!form.commit_host(), "already a local shell");
    assert_eq!(form.kind(), ProtocolKind::LocalShell);
}

#[test]
fn a_padded_mixed_case_localhost_switches_too() {
    let mut form = new_form();
    type_host(&mut form, " LocalHost ");
    assert_eq!(form.kind(), ProtocolKind::LocalShell);
}

#[test]
fn choosing_ssh_afterwards_keeps_localhost_as_the_host_and_never_switches_again() {
    let mut form = new_form();
    type_host(&mut form, "localhost");

    form.edit(Edit::Kind(ProtocolKind::Ssh)).expect("ssh");
    assert_eq!(form.general().host, "localhost");
    assert!(texts(&form, &shell_context()).contains(&strings::EDITOR_LABEL_HOST.to_owned()));

    type_host(&mut form, "LOCALHOST");
    type_host(&mut form, "localhost");
    assert_eq!(form.kind(), ProtocolKind::Ssh, "the user chose SSH");

    form.edit(Edit::Name("self".to_owned())).expect("name");
    let session = form.new_session_record();
    let ProtocolConfig::Ssh(ssh) = &session.protocol else {
        panic!("an SSH session to localhost");
    };
    assert_eq!(ssh.host, "localhost");
}

#[test]
fn picking_ssh_first_means_typing_localhost_never_switches() {
    let mut form = new_form();
    form.edit(Edit::Kind(ProtocolKind::Ssh)).expect("ssh");

    type_host(&mut form, "localhost");

    assert_eq!(form.kind(), ProtocolKind::Ssh);
    assert!(!form.switched_to_local());
}

#[test]
fn other_ways_to_name_this_computer_never_switch() {
    for host in [
        "127.0.0.1",
        "::1",
        "user@localhost",
        "localhost:22",
        "localhost.",
        "local",
    ] {
        let mut form = new_form();
        type_host(&mut form, host);
        assert_eq!(form.kind(), ProtocolKind::Ssh, "{host}");
    }
}

#[test]
fn a_protocol_other_than_the_default_never_switches() {
    let mut form = new_form();
    form.edit(Edit::Kind(ProtocolKind::Telnet)).expect("telnet");
    type_host(&mut form, "localhost");
    assert_eq!(form.kind(), ProtocolKind::Telnet);
}

#[test]
fn with_local_shells_off_committing_localhost_stays_ssh_and_the_kind_cannot_be_picked() {
    let mut form = SessionForm::new_session(None, local_shells_off());

    type_host(&mut form, "localhost");
    assert_eq!(form.kind(), ProtocolKind::Ssh);

    assert!(form.edit(Edit::Kind(ProtocolKind::LocalShell)).is_err());
    assert_eq!(form.kind(), ProtocolKind::Ssh);
}

#[test]
fn an_existing_ssh_session_to_localhost_stays_ssh_when_edited_and_saved() {
    let session = ssh_session("self", folder("Lab", None).id, "localhost");
    let mut form = SessionForm::from_session(&session, FieldPolicy::default());

    type_host(&mut form, "localhost");
    form.edit(Edit::Description("again".to_owned()))
        .expect("edit");

    assert_eq!(form.kind(), ProtocolKind::Ssh);
    let mut saved = session.clone();
    form.apply_to(&mut saved);
    assert!(matches!(&saved.protocol, ProtocolConfig::Ssh(ssh) if ssh.host == "localhost"));
}

#[test]
fn a_profile_form_never_switches() {
    let carrier = blank_record(SessionId::random(), ProtocolKind::Ssh);
    let mut form = SessionForm::build(
        carrier.id,
        true,
        EditorMode::Profile,
        super::general::GeneralForm::from_session(&carrier),
        super::protocol_tabs::ProtocolForms::from_config(&carrier.protocol),
        FieldPolicy::default(),
        Some(carrier),
    );

    let _ = form.edit(Edit::Host("localhost".to_owned()));

    assert_eq!(form.kind(), ProtocolKind::Ssh);
}

#[test]
fn switching_between_ssh_and_local_shell_keeps_the_shared_fields_and_the_host_draft() {
    let mut form = new_form();
    form.edit(Edit::Name("box".to_owned())).expect("name");
    form.edit(Edit::Description("mine".to_owned()))
        .expect("description");
    form.edit(Edit::Notes("notes".to_owned())).expect("notes");
    type_host(&mut form, "10.0.0.7");

    form.edit(Edit::Kind(ProtocolKind::LocalShell))
        .expect("local");
    assert_eq!(form.general().name, "box");
    assert_eq!(form.general().notes, "notes");
    form.edit(Edit::Kind(ProtocolKind::Ssh)).expect("ssh again");

    assert_eq!(form.general().host, "10.0.0.7");
    assert_eq!(form.general().description, "mine");
    let session = form.new_session_record();
    assert!(matches!(&session.protocol, ProtocolConfig::Ssh(ssh) if ssh.host == "10.0.0.7"));
}

#[test]
fn an_existing_local_shell_under_policy_off_is_read_only_but_shows_its_kind() {
    let mut session = blank_record(SessionId::random(), ProtocolKind::LocalShell);
    session.name = "shell".to_owned();
    let mut form = SessionForm::from_session(&session, local_shells_off());

    assert!(form.local_shell_locked());
    assert_eq!(form.field_state(FieldId::Name), RowState::AdminLocked);
    assert_eq!(
        form.field_state(FieldId::Description),
        RowState::AdminLocked
    );
    assert_eq!(form.field_state(FieldId::Protocol), RowState::AdminLocked);
    assert!(form.edit(Edit::Name("renamed".to_owned())).is_err());
    assert_eq!(form.general().name, "shell");

    let shown = texts(&form, &shell_context());
    assert!(shown.contains(&strings::protocol_kind_label(ProtocolKind::LocalShell).to_owned()));
    assert!(
        shown.contains(&strings::EDITOR_LOCAL_SHELLS_OFF.to_owned()),
        "{shown:?}"
    );
}

#[test]
fn an_existing_local_shell_is_editable_while_local_shells_are_allowed() {
    let session = blank_record(SessionId::random(), ProtocolKind::LocalShell);
    let mut form = SessionForm::from_session(&session, FieldPolicy::default());

    assert!(!form.local_shell_locked());
    assert!(form.edit(Edit::Description("ok".to_owned())).is_ok());
}
