//! Tests of the Protocols tab: the selector, the shell of each kind, the checks a save and a
//! change of the default make, and the banner.

use iced::Rectangle;
use iced::advanced::widget::{Id as WidgetId, Operation};
use transitus_core::model::{
    CredentialRef, KnockProtocol, KnockSequence, KnockStep, ProtocolConfig, ProxyRef,
    SshSessionConfig, TerminalSettings, TransferLimit,
};
use transitus_core::profiles::{ProfileStore, Profiles};
use transitus_core::settings::{LockedFields, LockedSessionField};
use transitus_term::session_log::SessionLogPolicy;

use super::*;
use crate::dialogs::profile_editors::shell::{Notice, Problem, Shell};
use crate::dialogs::session_editor::{
    Edit, ErrorKind, ForwardingEdit, JumpDraft, KnockEdit, ProtocolEdit, ProtocolKind as TabKind,
    SshEdit, Tab, TerminalEdit,
};
use crate::panels::focus_probe::Probe;
use crate::settings_screen::RowState;

type Editor<K> = ProtocolEditor<K>;
type Msg<K> = MessageOf<Editor<K>>;

/// A kind of the tab, with the way its messages and its shell are reached.
trait Kind: EditedKind + std::fmt::Debug + PartialEq {
    fn wrap(message: Msg<Self>) -> ProtocolMessage;
    fn shell(panes: &Panes) -> Option<&Shell<Editor<Self>>>;
}

macro_rules! kinds {
    ($($variant:ident: $kind:ty),+ $(,)?) => {
        $(impl Kind for $kind {
            fn wrap(message: Msg<Self>) -> ProtocolMessage {
                ProtocolMessage::$variant(message)
            }

            fn shell(panes: &Panes) -> Option<&Shell<Editor<Self>>> {
                match panes {
                    Panes::$variant(pane) => Some(&pane.shell),
                    _ => None,
                }
            }
        })+
    };
}

kinds! {
    Ssh: SshProtocolProfile,
    Sftp: SftpProtocolProfile,
    Scp: ScpProtocolProfile,
    Telnet: TelnetProtocolProfile,
    Serial: SerialProtocolProfile,
    Rdp: RdpProtocolProfile,
    Vnc: VncProtocolProfile,
    Ftp: FtpProtocolProfile,
    LocalShell: LocalShellProtocolProfile,
}

struct Fixture {
    dir: tempfile::TempDir,
    pane: ProtocolPane,
}

fn fixture() -> Fixture {
    fixture_in(
        tempfile::tempdir().expect("tempdir"),
        FieldPolicy::default(),
    )
}

/// The tab over `dir`, opened after what the test stored there.
fn fixture_in(dir: tempfile::TempDir, policy: FieldPolicy) -> Fixture {
    let offers = PaneOffers {
        policy,
        ..PaneOffers::default()
    };
    let mut pane = ProtocolPane::open(dir.path(), &offers).expect("open");
    pane.read_now();
    Fixture { dir, pane }
}

impl Fixture {
    fn send(&mut self, message: ProtocolMessage) -> Outcome {
        self.pane.update(message)
    }

    fn to<K: Kind>(&mut self, message: Msg<K>) -> Outcome {
        self.send(K::wrap(message))
    }

    fn form<K: Kind>(&mut self, message: session_editor::Message) {
        self.to::<K>(ShellMessage::Edit(FormEdit::Form(message)));
    }

    fn edit<K: Kind>(&mut self, edit: Edit) {
        self.form::<K>(session_editor::Message::Edit(edit));
    }

    /// Expands every section of the open form, so each of its rows is drawn.
    fn expand<K: Kind>(&mut self) {
        self.form::<K>(session_editor::Message::ExpandAll);
    }

    fn shell<K: Kind>(&self) -> &Shell<Editor<K>> {
        K::shell(self.pane.pane()).expect("the kind's shell is shown")
    }

    fn editor<K: Kind>(&self) -> &Editor<K> {
        self.shell::<K>().editor().expect("a profile is open")
    }

    fn id_of<K: Kind>(&self, name: &str) -> ProtocolProfileId {
        self.shell::<K>()
            .entries()
            .iter()
            .find(|entry| entry.name == name)
            .expect("listed")
            .id
    }

    /// Creates and saves a profile of `K` named `name`, left open.
    fn create<K: Kind>(&mut self, name: &str) -> ProtocolProfileId {
        self.send(ProtocolMessage::Protocol(K::PROTOCOL));
        self.to::<K>(ShellMessage::New);
        self.to::<K>(ShellMessage::Name(name.to_owned()));
        self.to::<K>(ShellMessage::Save);
        assert!(
            self.shell::<K>().problems().is_empty(),
            "{:?}",
            self.shell::<K>().problems()
        );
        self.id_of::<K>(name)
    }

    fn stored<K: Kind>(&self, id: ProtocolProfileId) -> K {
        ProfileStore::<K>::open(self.dir.path())
            .expect("store")
            .load(id)
            .expect("stored")
    }

    fn default_of<K: Kind>(&self) -> Option<ProtocolProfileId> {
        Profiles::<K>::open(self.dir.path())
            .expect("profiles")
            .default_id()
    }

    fn sessions(&self) -> TypedStore<Session> {
        TypedStore::open(self.dir.path(), MAX_BACKUPS).expect("sessions")
    }
}

pub(super) fn session(name: &str, profile: Option<ProtocolProfileId>) -> Session {
    Session {
        accent: None,
        id: SessionId::random(),
        name: name.to_owned(),
        folder: None,
        tags: Vec::new(),
        protocol: ProtocolConfig::Ssh(SshSessionConfig {
            host: format!("{name}.lab"),
            ..Default::default()
        }),
        schema_version: Session::SCHEMA_VERSION,
        description: String::new(),
        notes: String::new(),
        protocol_profile: profile,
        terminal: TerminalSettings::default(),
        order: None,
    }
}

pub(super) fn save_sessions(dir: &tempfile::TempDir, sessions: &[&Session]) {
    let store = TypedStore::<Session>::open(dir.path(), MAX_BACKUPS).expect("sessions");
    for session in sessions {
        store.save(session).expect("save session");
    }
}

fn save_profile<K: Kind>(dir: &tempfile::TempDir, profile: &K) {
    ProfileStore::<K>::open(dir.path())
        .expect("store")
        .save(profile)
        .expect("save profile");
}

fn make_default<K: Kind>(dir: &tempfile::TempDir, id: Option<ProtocolProfileId>) {
    Profiles::<K>::open(dir.path())
        .expect("profiles")
        .set_default(id)
        .expect("default");
}

struct Texts(Vec<String>);

impl Operation for Texts {
    fn text(&mut self, _: Option<&WidgetId>, _: Rectangle, text: &str) {
        self.0.push(text.to_owned());
    }

    fn traverse(&mut self, operate: &mut dyn FnMut(&mut dyn Operation)) {
        operate(self);
    }
}

pub(super) fn texts<M>(view: Element<'_, M>) -> Vec<String> {
    let mut texts = Texts(Vec::new());
    Probe::new(view).operate(&mut texts);
    texts.0
}

/// Creates, renames, duplicates, makes default and deletes a profile of `K`; the built-in
/// cannot be saved or deleted.
fn manage<K: Kind>(f: &mut Fixture) -> ProtocolProfileId {
    let id = f.create::<K>("Office");
    let builtin = K::PROTOCOL.builtin_id();
    let names = |f: &Fixture| -> Vec<String> {
        f.shell::<K>()
            .entries()
            .iter()
            .map(|entry| entry.name.clone())
            .collect()
    };
    assert!(names(f).contains(&"Office".to_owned()), "{:?}", K::PROTOCOL);
    assert!(
        f.shell::<K>()
            .entries()
            .iter()
            .any(|entry| entry.id == builtin && entry.builtin),
        "the built-in is listed"
    );

    f.to::<K>(ShellMessage::Name("Lab".to_owned()));
    f.to::<K>(ShellMessage::Save);
    assert_eq!(f.stored::<K>(id).name(), "Lab");

    f.to::<K>(ShellMessage::Duplicate);
    f.to::<K>(ShellMessage::Save);
    let copy = f.id_of::<K>("Lab copy");
    assert_ne!(copy, id);

    f.to::<K>(ShellMessage::Select(id));
    f.to::<K>(ShellMessage::ToggleDefault);
    assert_eq!(f.default_of::<K>(), Some(id));
    assert!(f.editor::<K>().is_default);

    f.to::<K>(ShellMessage::Select(copy));
    f.to::<K>(ShellMessage::Delete);
    f.to::<K>(ShellMessage::ConfirmDelete);
    assert!(!names(f).contains(&"Lab copy".to_owned()));

    f.to::<K>(ShellMessage::Select(builtin));
    assert!(f.shell::<K>().is_read_only());
    f.to::<K>(ShellMessage::Name("Mine".to_owned()));
    f.to::<K>(ShellMessage::Save);
    f.to::<K>(ShellMessage::Delete);
    f.to::<K>(ShellMessage::ConfirmDelete);
    assert!(
        f.shell::<K>()
            .entries()
            .iter()
            .any(|entry| entry.id == builtin)
    );
    assert_eq!(
        ProfileStore::<K>::open(f.dir.path())
            .expect("store")
            .list()
            .expect("list")
            .iter()
            .filter(|entry| !entry.builtin)
            .count(),
        1,
        "only Lab is stored"
    );
    id
}

#[test]
fn every_protocol_manages_its_profiles_and_keeps_a_default_of_its_own() {
    let mut f = fixture();
    let ids = [
        manage::<SshProtocolProfile>(&mut f),
        manage::<SftpProtocolProfile>(&mut f),
        manage::<ScpProtocolProfile>(&mut f),
        manage::<TelnetProtocolProfile>(&mut f),
        manage::<SerialProtocolProfile>(&mut f),
        manage::<RdpProtocolProfile>(&mut f),
        manage::<VncProtocolProfile>(&mut f),
        manage::<FtpProtocolProfile>(&mut f),
        manage::<LocalShellProtocolProfile>(&mut f),
    ];

    let defaults = [
        f.default_of::<SshProtocolProfile>(),
        f.default_of::<SftpProtocolProfile>(),
        f.default_of::<ScpProtocolProfile>(),
        f.default_of::<TelnetProtocolProfile>(),
        f.default_of::<SerialProtocolProfile>(),
        f.default_of::<RdpProtocolProfile>(),
        f.default_of::<VncProtocolProfile>(),
        f.default_of::<FtpProtocolProfile>(),
        f.default_of::<LocalShellProtocolProfile>(),
    ];
    assert_eq!(
        defaults,
        ids.map(Some),
        "each protocol keeps its own default"
    );

    f.send(ProtocolMessage::Protocol(ProfileProtocol::Ssh));
    f.to::<SshProtocolProfile>(ShellMessage::Select(ids[0]));
    f.to::<SshProtocolProfile>(ShellMessage::ToggleDefault);
    assert_eq!(f.default_of::<SshProtocolProfile>(), None);
    assert_eq!(
        f.default_of::<SftpProtocolProfile>(),
        Some(ids[1]),
        "removing one default leaves the others"
    );
}

/// Opens the built-in of `K`: every row is shown and none edits; its duplicate edits.
fn freeze<K: Kind>(f: &mut Fixture) {
    f.send(ProtocolMessage::Protocol(K::PROTOCOL));
    let builtin = K::builtin(K::PROTOCOL.builtin_id()).expect("a built-in");
    f.to::<K>(ShellMessage::Select(builtin.profile_id()));
    assert!(f.shell::<K>().is_read_only(), "{:?}", K::PROTOCOL);

    let fields = [
        FieldId::Port,
        FieldId::Credential,
        FieldId::Jump,
        FieldId::TerminalColor,
        FieldId::TabTitle,
    ];
    for field in fields {
        assert_eq!(
            f.editor::<K>().form().field_state(field),
            RowState::Fixed,
            "{:?} {field:?}",
            K::PROTOCOL
        );
    }
    let opened = f.editor::<K>().draft();
    f.edit::<K>(Edit::Port("2222".to_owned()));
    f.edit::<K>(Edit::Credential(None));
    f.edit::<K>(Edit::Inherit(FieldId::Port));
    let editor = f.editor::<K>();
    assert_eq!(editor.draft(), opened, "{:?}", K::PROTOCOL);
    assert!(!editor.is_dirty() && !f.shell::<K>().is_dirty());
    assert_eq!(editor.build(&builtin), Ok(builtin), "{:?}", K::PROTOCOL);

    f.to::<K>(ShellMessage::Duplicate);
    assert!(!f.shell::<K>().is_read_only());
    for field in fields {
        assert_eq!(
            f.editor::<K>().form().field_state(field),
            RowState::Editable,
            "{:?} {field:?}",
            K::PROTOCOL
        );
    }
}

#[test]
fn every_builtin_protocol_profile_is_shown_read_only_and_its_duplicate_edits() {
    freeze::<SshProtocolProfile>(&mut fixture());
    freeze::<SftpProtocolProfile>(&mut fixture());
    freeze::<ScpProtocolProfile>(&mut fixture());
    freeze::<TelnetProtocolProfile>(&mut fixture());
    freeze::<SerialProtocolProfile>(&mut fixture());
    freeze::<RdpProtocolProfile>(&mut fixture());
    freeze::<VncProtocolProfile>(&mut fixture());
    freeze::<FtpProtocolProfile>(&mut fixture());
    freeze::<LocalShellProtocolProfile>(&mut fixture());
}

#[test]
fn a_built_in_form_has_no_control_to_type_in_and_the_banner_keeps_only_its_usage() {
    use crate::dialogs::keys::harness::Ui;

    let mut f = fixture();
    let builtin = SshProtocolProfile::builtin_profile().id;
    f.to::<SshProtocolProfile>(ShellMessage::Select(builtin));
    let frozen = Ui::new(f.editor::<SshProtocolProfile>().form().view())
        .focusables()
        .len();
    f.to::<SshProtocolProfile>(ShellMessage::ToggleDefault);
    assert_eq!(f.default_of::<SshProtocolProfile>(), Some(builtin));
    let lines = f.editor::<SshProtocolProfile>().banner_lines();
    assert!(
        !lines.is_empty()
            && lines
                .iter()
                .all(|line| matches!(line, BannerLine::Usage(_))),
        "{lines:?}"
    );

    f.to::<SshProtocolProfile>(ShellMessage::Duplicate);
    let editable = Ui::new(f.editor::<SshProtocolProfile>().form().view())
        .focusables()
        .len();
    assert!(
        frozen < editable,
        "{frozen} controls frozen, {editable} editable"
    );
}

#[test]
fn a_profile_form_offers_the_credential_manager_and_asks_the_app_for_it_once() {
    use crate::dialogs::keys::harness::Ui;

    let mut f = fixture();
    f.to::<SshProtocolProfile>(ShellMessage::Select(
        SshProtocolProfile::builtin_profile().id,
    ));
    f.to::<SshProtocolProfile>(ShellMessage::Duplicate);
    let button =
        WidgetId::from("session-editor-manage-credentials-18446744073709551615".to_owned());
    let pressed = {
        let mut ui = Ui::new(f.editor::<SshProtocolProfile>().form().view());
        ui.focus(button);
        ui.tap(iced::keyboard::key::Named::Enter)
    };
    assert_eq!(format!("{pressed:?}"), "[ManageCredentials]");
    assert!(!f.pane.take_credential_request(), "nothing was sent yet");

    f.to::<SshProtocolProfile>(ShellMessage::Edit(FormEdit::Form(
        session_editor::Message::ManageCredentials,
    )));

    assert!(f.pane.take_credential_request());
    assert!(!f.pane.take_credential_request(), "asked once");
}

#[test]
fn the_selector_lists_every_protocol_and_shows_the_one_picked() {
    let mut f = fixture();
    assert_eq!(f.pane.protocol(), ProfileProtocol::Ssh);
    let shown = texts(f.pane.view());
    assert!(
        shown.contains(&strings::PROTOCOL_PROFILE_SELECTOR.to_owned()),
        "{shown:?}"
    );

    for protocol in ProfileProtocol::ALL {
        f.send(ProtocolMessage::Protocol(protocol));
        assert_eq!(f.pane.protocol(), protocol);
    }
    assert_eq!(
        ProfileProtocol::ALL.map(strings::profile_protocol_label),
        [
            "SSH",
            "SFTP",
            "SCP",
            "Telnet",
            "Serial",
            "RDP",
            "VNC",
            "FTP/FTPS",
            "Local shell"
        ]
    );
}

#[test]
fn switching_the_protocol_with_unsaved_changes_asks_and_only_a_discard_switches() {
    let mut f = fixture();
    f.to::<SshProtocolProfile>(ShellMessage::New);

    f.send(ProtocolMessage::Protocol(ProfileProtocol::Telnet));
    assert_eq!(f.pane.protocol(), ProfileProtocol::Ssh, "still on SSH");
    assert!(f.shell::<SshProtocolProfile>().is_confirming_discard());

    f.to::<SshProtocolProfile>(ShellMessage::KeepEditing);
    assert!(f.shell::<SshProtocolProfile>().is_new(), "kept");
    f.to::<SshProtocolProfile>(ShellMessage::Discard);
    assert_eq!(
        f.pane.protocol(),
        ProfileProtocol::Ssh,
        "keep editing dropped the switch"
    );

    f.to::<SshProtocolProfile>(ShellMessage::New);
    f.send(ProtocolMessage::Protocol(ProfileProtocol::Telnet));
    assert_eq!(
        f.to::<SshProtocolProfile>(ShellMessage::Discard),
        Outcome::Stay,
        "the tab stays open"
    );
    assert_eq!(f.pane.protocol(), ProfileProtocol::Telnet);
}

#[test]
fn leaving_the_tab_with_unsaved_changes_asks_and_a_discard_leaves() {
    let mut f = fixture();
    f.send(ProtocolMessage::Protocol(ProfileProtocol::Rdp));
    assert_eq!(f.pane.request_leave(), Outcome::Leave, "nothing to lose");

    f.to::<RdpProtocolProfile>(ShellMessage::New);
    f.send(ProtocolMessage::Protocol(ProfileProtocol::Vnc));
    assert_eq!(f.pane.request_leave(), Outcome::Stay);
    assert_eq!(
        f.to::<RdpProtocolProfile>(ShellMessage::Discard),
        Outcome::Leave,
        "the tab switch replaced the protocol switch"
    );
}

#[test]
fn deleting_a_used_profile_moves_its_sessions_to_the_protocol_default() {
    let dir = tempfile::tempdir().expect("tempdir");
    let profile = SshProtocolProfile::empty("Jump hosts".to_owned());
    let core = session("core", Some(profile.id));
    save_profile(&dir, &profile);
    save_sessions(&dir, &[&core]);
    let mut f = fixture_in(dir, FieldPolicy::default());

    f.to::<SshProtocolProfile>(ShellMessage::Select(profile.id));
    f.to::<SshProtocolProfile>(ShellMessage::Delete);
    let (referrers, _) = f
        .shell::<SshProtocolProfile>()
        .delete_question()
        .expect("asks");
    assert_eq!(referrers.len(), 1);
    f.to::<SshProtocolProfile>(ShellMessage::Replacement(None));
    let question = f.pane.question().expect("asks").view();
    assert!(
        texts(question).contains(&strings::protocol_profile_delete_note(1, false)),
        "the note says where they go"
    );
    f.to::<SshProtocolProfile>(ShellMessage::ConfirmDelete);

    let stored = f.sessions().load(core.id).expect("load").into_value();
    assert_eq!(stored.protocol_profile, None, "inherits the default now");
    assert!(
        !f.shell::<SshProtocolProfile>()
            .entries()
            .iter()
            .any(|entry| entry.id == profile.id)
    );
}

#[test]
fn a_locked_unit_cannot_be_enabled_in_a_profile() {
    let locked = LockedFields {
        ssh_agent_forwarding: true,
        ..LockedFields::default()
    };
    let policy = FieldPolicy::from_settings(&locked, SessionLogPolicy::unrestricted());
    let dir = tempfile::tempdir().expect("tempdir");
    // A profile saved before the policy locked agent forwarding.
    let mut older = SshProtocolProfile::empty("Older".to_owned());
    older.ssh_extras.agent_forwarding = Some(true);
    save_profile(&dir, &older);
    let mut f = fixture_in(dir, policy);

    f.to::<SshProtocolProfile>(ShellMessage::New);
    assert_eq!(
        f.editor::<SshProtocolProfile>()
            .form()
            .field_state(FieldId::AgentForwarding),
        RowState::AdminLocked,
        "the row shows the lock"
    );
    f.edit::<SshProtocolProfile>(Edit::Protocol(ProtocolEdit::Ssh(SshEdit::Forwarding(
        ForwardingEdit::Agent(true),
    ))));
    assert_eq!(
        f.editor::<SshProtocolProfile>()
            .draft()
            .ssh_extras
            .agent_forwarding,
        None,
        "the edit was refused"
    );

    // A copy of the older profile would turn it on with a new profile: refused.
    f.to::<SshProtocolProfile>(ShellMessage::Select(older.id));
    f.to::<SshProtocolProfile>(ShellMessage::Discard);
    f.to::<SshProtocolProfile>(ShellMessage::Duplicate);
    f.to::<SshProtocolProfile>(ShellMessage::Save);
    assert_eq!(
        f.shell::<SshProtocolProfile>().problems(),
        [Problem::Editor(strings::editor_locked_change(
            LockedSessionField::SshAgentForwarding
        ))]
    );
    assert!(f.shell::<SshProtocolProfile>().is_new(), "not saved");
}

#[test]
fn a_locked_knock_cannot_be_set_in_a_profile_and_a_copy_that_holds_one_is_refused() {
    let locked = LockedFields {
        ssh_port_knocking: true,
        ..LockedFields::default()
    };
    let policy = FieldPolicy::from_settings(&locked, SessionLogPolicy::unrestricted());
    let dir = tempfile::tempdir().expect("tempdir");
    // A profile saved before the policy forbade knocking.
    let mut older = SshProtocolProfile::empty("Older".to_owned());
    older.ssh.knock = Some(KnockSequence(vec![KnockStep {
        port: 7000,
        protocol: KnockProtocol::Tcp,
        delay_ms: 0,
    }]));
    save_profile(&dir, &older);
    let mut f = fixture_in(dir, policy);

    f.to::<SshProtocolProfile>(ShellMessage::New);
    assert_eq!(
        f.editor::<SshProtocolProfile>()
            .form()
            .field_state(FieldId::SshPortKnock),
        RowState::AdminLocked,
        "the row shows the lock"
    );
    f.edit::<SshProtocolProfile>(Edit::Protocol(ProtocolEdit::Ssh(SshEdit::Knock(
        KnockEdit::NoKnock,
    ))));
    assert_eq!(
        f.editor::<SshProtocolProfile>().draft().ssh.knock,
        None,
        "the edit was refused"
    );

    f.to::<SshProtocolProfile>(ShellMessage::Select(older.id));
    f.to::<SshProtocolProfile>(ShellMessage::Discard);
    f.to::<SshProtocolProfile>(ShellMessage::Duplicate);
    f.to::<SshProtocolProfile>(ShellMessage::Save);
    assert_eq!(
        f.shell::<SshProtocolProfile>().problems(),
        [Problem::Editor(strings::editor_locked_change(
            LockedSessionField::SshPortKnocking
        ))]
    );
    assert!(f.shell::<SshProtocolProfile>().is_new(), "not saved");
}

/// A session `jump` that inherits its connect through, and an SSH profile `hop` that connects
/// through `jump`.
fn jump_and_hop() -> (Session, SshProtocolProfile) {
    let jump = session("jump", None);
    let mut hop = SshProtocolProfile::empty("Through jump".to_owned());
    hop.connect_through.connect_through = Some(ProxyChoice::Via(ProxyRef::Session(jump.id)));
    (jump, hop)
}

#[test]
fn making_a_default_that_its_jump_session_inherits_is_refused_until_it_connects_directly() {
    let dir = tempfile::tempdir().expect("tempdir");
    let (jump, hop) = jump_and_hop();
    save_sessions(&dir, &[&jump]);
    save_profile(&dir, &hop);
    let mut f = fixture_in(dir, FieldPolicy::default());
    f.to::<SshProtocolProfile>(ShellMessage::Select(hop.id));

    f.to::<SshProtocolProfile>(ShellMessage::ToggleDefault);

    assert_eq!(f.default_of::<SshProtocolProfile>(), None, "refused");
    let problems = f.shell::<SshProtocolProfile>().problems();
    assert_eq!(problems.len(), 1);
    assert!(
        matches!(&problems[0], Problem::Editor(line) if line.contains("jump -> jump")),
        "{problems:?}"
    );
    let fixes: Vec<SessionId> = f
        .editor::<SshProtocolProfile>()
        .loop_fixes()
        .iter()
        .map(|step| step.id)
        .collect();
    assert_eq!(fixes, [jump.id]);
    let shown = texts(f.pane.view());
    assert!(shown.contains(&strings::editor_connect_directly("jump")));

    f.to::<SshProtocolProfile>(ShellMessage::Edit(FormEdit::ConnectDirectly(jump.id)));
    assert!(f.editor::<SshProtocolProfile>().loop_fixes().is_empty());
    f.to::<SshProtocolProfile>(ShellMessage::ToggleDefault);

    assert_eq!(f.default_of::<SshProtocolProfile>(), Some(hop.id));
    assert!(f.shell::<SshProtocolProfile>().problems().is_empty());
}

#[test]
fn saving_a_default_whose_jump_session_inherits_it_is_refused_until_it_connects_directly() {
    let dir = tempfile::tempdir().expect("tempdir");
    let (jump, mut hop) = jump_and_hop();
    let target = hop.connect_through.connect_through.take();
    save_sessions(&dir, &[&jump]);
    save_profile(&dir, &hop);
    make_default::<SshProtocolProfile>(&dir, Some(hop.id));
    let mut f = fixture_in(dir, FieldPolicy::default());
    f.to::<SshProtocolProfile>(ShellMessage::Select(hop.id));

    f.edit::<SshProtocolProfile>(Edit::Jump(JumpDraft::Session(jump.id)));
    f.to::<SshProtocolProfile>(ShellMessage::Save);

    assert_eq!(
        f.stored::<SshProtocolProfile>(hop.id)
            .connect_through
            .connect_through,
        None,
        "nothing written"
    );
    assert_eq!(
        f.editor::<SshProtocolProfile>()
            .loop_fixes()
            .iter()
            .map(|step| step.name.as_str())
            .collect::<Vec<_>>(),
        ["jump"]
    );

    f.to::<SshProtocolProfile>(ShellMessage::Edit(FormEdit::ConnectDirectly(jump.id)));
    f.to::<SshProtocolProfile>(ShellMessage::Save);
    // No session inherits the hop any more, so nothing is asked.
    assert!(!f.pane.is_confirming());

    assert!(
        f.shell::<SshProtocolProfile>().problems().is_empty(),
        "{:?}",
        f.shell::<SshProtocolProfile>().problems()
    );
    assert_eq!(
        f.stored::<SshProtocolProfile>(hop.id)
            .connect_through
            .connect_through,
        target
    );
}

#[test]
fn no_fix_is_offered_while_the_connect_through_is_locked() {
    let dir = tempfile::tempdir().expect("tempdir");
    let (jump, hop) = jump_and_hop();
    save_sessions(&dir, &[&jump]);
    save_profile(&dir, &hop);
    let locked = LockedFields {
        proxy: true,
        ..LockedFields::default()
    };
    let policy = FieldPolicy::from_settings(&locked, SessionLogPolicy::unrestricted());
    let mut f = fixture_in(dir, policy);
    f.to::<SshProtocolProfile>(ShellMessage::Select(hop.id));

    f.to::<SshProtocolProfile>(ShellMessage::ToggleDefault);

    assert_eq!(f.default_of::<SshProtocolProfile>(), None);
    assert!(f.editor::<SshProtocolProfile>().loop_fixes().is_empty());
}

#[test]
fn a_new_profile_starts_from_the_built_in_values_and_stores_no_unit() {
    let mut f = fixture();
    f.to::<SshProtocolProfile>(ShellMessage::New);

    let shown = texts(f.pane.view());
    assert!(shown.contains(&strings::PROTOCOL_PROFILE_NEW_NOTE.to_owned()));

    f.to::<SshProtocolProfile>(ShellMessage::Name("Plain".to_owned()));
    f.to::<SshProtocolProfile>(ShellMessage::Save);
    let id = f.id_of::<SshProtocolProfile>("Plain");
    let stored = f.stored::<SshProtocolProfile>(id);
    let blank = SshProtocolProfile {
        id,
        name: "Plain".to_owned(),
        ..SshProtocolProfile::empty(String::new())
    };
    assert_eq!(stored, blank, "every unit inherits");
}

#[test]
fn a_duplicate_of_the_default_copies_only_the_units_it_sets() {
    let dir = tempfile::tempdir().expect("tempdir");
    let mut default = SshProtocolProfile::empty("Lab default".to_owned());
    default.endpoint.port = Some(2200);
    save_profile(&dir, &default);
    make_default::<SshProtocolProfile>(&dir, Some(default.id));
    let mut f = fixture_in(dir, FieldPolicy::default());
    f.to::<SshProtocolProfile>(ShellMessage::Select(default.id));

    f.to::<SshProtocolProfile>(ShellMessage::Duplicate);
    f.to::<SshProtocolProfile>(ShellMessage::Save);

    let copy_id = f.id_of::<SshProtocolProfile>("Lab default copy");
    let copy = f.stored::<SshProtocolProfile>(copy_id);
    let expected = SshProtocolProfile {
        id: copy_id,
        name: "Lab default copy".to_owned(),
        ..default.clone()
    };
    assert_eq!(copy, expected, "only the port is set");
    assert_eq!(
        f.default_of::<SshProtocolProfile>(),
        Some(default.id),
        "the copy is not the default"
    );
}

#[test]
fn turning_the_cleartext_opt_in_on_asks_and_cancel_leaves_it_unset() {
    let mut f = fixture();
    f.send(ProtocolMessage::Protocol(ProfileProtocol::Ftp));
    f.to::<FtpProtocolProfile>(ShellMessage::New);
    let cleartext = |f: &Fixture| {
        f.editor::<FtpProtocolProfile>()
            .draft()
            .cleartext
            .allow_cleartext_credential
    };

    f.form::<FtpProtocolProfile>(session_editor::Message::AskCleartext);
    assert!(f.pane.is_confirming());
    assert!(f.pane.question().is_some(), "the risk is stated");
    let cancel = f.pane.escape_message().expect("Escape cancels");
    assert_eq!(
        format!("{:?}", f.pane.default_message()),
        format!("{:?}", Some(cancel.clone())),
        "Enter cancels too"
    );
    f.send(cancel);
    assert!(!f.pane.is_confirming());
    assert_eq!(cleartext(&f), None, "still inherited");

    f.form::<FtpProtocolProfile>(session_editor::Message::AskCleartext);
    f.form::<FtpProtocolProfile>(session_editor::Message::CleartextAnswered(true));
    assert_eq!(cleartext(&f), Some(true));
}

fn with_login<K: Kind>(mut profile: K, cleartext: Option<bool>) -> K {
    profile.login_unit_mut().expect("a login").credential =
        Some(CredentialChoice::Use(CredentialRef::random()));
    if let Some(unit) = profile.cleartext_unit_mut() {
        unit.allow_cleartext_credential = cleartext;
    }
    profile
}

fn has_quick_connect_line<K: Kind>(profile: &K, is_default: bool) -> bool {
    banner(profile, is_default, false, &Census::default()).contains(&BannerLine::Warning(
        strings::protocol_profile_quick_connect_warning(K::PROTOCOL),
    ))
}

#[test]
fn only_a_telnet_ftp_or_vnc_default_with_a_credential_and_the_opt_in_warns_of_quick_connects() {
    let telnet = with_login(TelnetProtocolProfile::empty("T".to_owned()), Some(true));
    let ftp = with_login(FtpProtocolProfile::empty("F".to_owned()), Some(true));
    let vnc = with_login(VncProtocolProfile::empty("V".to_owned()), Some(true));
    assert!(has_quick_connect_line(&telnet, true));
    assert!(has_quick_connect_line(&ftp, true));
    assert!(has_quick_connect_line(&vnc, true));

    assert!(!has_quick_connect_line(&ftp, false), "not the default");
    let no_opt_in = with_login(FtpProtocolProfile::empty("F".to_owned()), Some(false));
    assert!(!has_quick_connect_line(&no_opt_in, true));
    let mut no_credential = ftp.clone();
    no_credential.login.credential = None;
    assert!(!has_quick_connect_line(&no_credential, true));
    let ssh = with_login(SshProtocolProfile::empty("S".to_owned()), None);
    assert!(!has_quick_connect_line(&ssh, true));
}

#[test]
fn a_default_banner_says_what_it_applies_to_and_warns_per_unit_with_its_inheritors() {
    let dir = tempfile::tempdir().expect("tempdir");
    let mut default = SshProtocolProfile::empty("Lab default".to_owned());
    default.endpoint.port = Some(2200);
    default.login.credential = Some(CredentialChoice::Use(CredentialRef::random()));
    let mut keeps_own = session("keeps-own", None);
    *keeps_own.protocol.credential_mut().expect("a credential") =
        Some(CredentialChoice::Use(CredentialRef::random()));
    save_profile(&dir, &default);
    make_default::<SshProtocolProfile>(&dir, Some(default.id));
    save_sessions(&dir, &[&session("a", None), &keeps_own]);
    let mut f = fixture_in(dir, FieldPolicy::default());
    f.to::<SshProtocolProfile>(ShellMessage::Select(default.id));
    let census = f.editor::<SshProtocolProfile>().census().clone();

    let lines = banner(&default, true, false, &census);

    assert_eq!(
        lines.first(),
        Some(&BannerLine::Default(strings::protocol_profile_applies(
            ProfileProtocol::Ssh
        )))
    );
    assert!(lines.contains(&BannerLine::Warning(
        strings::protocol_profile_unit_warning(RiskUnit::Credential, 1)
    )));
    assert!(lines.iter().any(|line| matches!(
        line,
        BannerLine::Warning(text) if text.starts_with("Sets the port")
    )));
    assert_eq!(
        lines.last(),
        Some(&BannerLine::Usage(strings::protocol_profile_used_by(2)))
    );
    assert_eq!(
        banner(&default, false, false, &census),
        [BannerLine::Usage(strings::protocol_profile_used_by(0))],
        "only who uses it"
    );
    let shown = texts(f.pane.view());
    assert!(shown.contains(&strings::protocol_profile_applies(ProfileProtocol::Ssh)));
}

#[test]
fn a_default_ssh_sftp_or_scp_profile_with_a_sequence_warns_that_sessions_inherit_it() {
    use transitus_core::model::{KnockProtocol, KnockSequence, KnockStep};

    fn warns<K: EditedKind>(
        mut profile: K,
        knock: Option<KnockSequence>,
        is_default: bool,
    ) -> bool {
        profile.ssh_mut().expect("an ssh connection").knock = knock;
        let census = Census::default();
        banner(&profile, is_default, false, &census).contains(&BannerLine::Warning(
            strings::protocol_profile_unit_warning(RiskUnit::Knock, 0),
        ))
    }
    let sequence = Some(KnockSequence(vec![KnockStep {
        port: 7000,
        protocol: KnockProtocol::Tcp,
        delay_ms: 100,
    }]));
    let ssh = || SshProtocolProfile::empty("S".to_owned());
    let sftp = || SftpProtocolProfile::empty("F".to_owned());
    let scp = || ScpProtocolProfile::empty("C".to_owned());

    assert!(warns(ssh(), sequence.clone(), true));
    assert!(warns(sftp(), sequence.clone(), true));
    assert!(warns(scp(), sequence.clone(), true));
    assert!(!warns(ssh(), sequence, false), "only a default warns");
    assert!(
        !warns(ssh(), Some(KnockSequence::default()), true),
        "no knock reaches nobody"
    );
    assert!(!warns(ssh(), None, true));
}

#[test]
fn saving_a_change_to_an_inherited_credential_names_the_sessions_that_inherit_it() {
    let dir = tempfile::tempdir().expect("tempdir");
    let default = SshProtocolProfile::empty("Lab default".to_owned());
    let other = SshProtocolProfile::empty("Other".to_owned());
    let mut keeps_own = session("keeps-own", None);
    *keeps_own.protocol.credential_mut().expect("a credential") =
        Some(CredentialChoice::Use(CredentialRef::random()));
    save_profile(&dir, &default);
    save_profile(&dir, &other);
    make_default::<SshProtocolProfile>(&dir, Some(default.id));
    save_sessions(
        &dir,
        &[
            &session("inherits", None),
            &keeps_own,
            &session("names-other", Some(other.id)),
            &session("names-it", Some(default.id)),
        ],
    );
    let mut f = fixture_in(dir, FieldPolicy::default());
    f.to::<SshProtocolProfile>(ShellMessage::Select(default.id));
    let credential = CredentialRef::random();

    f.edit::<SshProtocolProfile>(Edit::Credential(Some(credential)));
    f.to::<SshProtocolProfile>(ShellMessage::Save);

    let question = f.pane.question().expect("asks first");
    assert!(
        texts(question.view()).contains(&strings::protocol_profile_save_question(
            &[RiskUnit::Credential],
            2
        )),
        "inherits and names-it"
    );
    assert_eq!(
        f.stored::<SshProtocolProfile>(default.id).login.credential,
        None,
        "not saved yet"
    );
    f.to::<SshProtocolProfile>(ShellMessage::KeepEditing);
    assert!(f.shell::<SshProtocolProfile>().is_dirty(), "still unsaved");

    f.to::<SshProtocolProfile>(ShellMessage::Save);
    f.to::<SshProtocolProfile>(ShellMessage::Proceed);
    assert_eq!(
        f.stored::<SshProtocolProfile>(default.id).login.credential,
        Some(CredentialChoice::Use(credential))
    );
    assert_eq!(
        f.shell::<SshProtocolProfile>().notice(),
        Some(&Notice::Saved)
    );
}

#[test]
fn a_change_nobody_inherits_and_a_change_of_another_unit_save_without_asking() {
    let dir = tempfile::tempdir().expect("tempdir");
    let named = SshProtocolProfile::empty("Named".to_owned());
    let mut keeps_own = session("keeps-own", Some(named.id));
    *keeps_own.protocol.credential_mut().expect("a credential") =
        Some(CredentialChoice::Use(CredentialRef::random()));
    save_profile(&dir, &named);
    save_sessions(&dir, &[&keeps_own, &session("default-path", None)]);
    let mut f = fixture_in(dir, FieldPolicy::default());
    f.to::<SshProtocolProfile>(ShellMessage::Select(named.id));

    f.edit::<SshProtocolProfile>(Edit::Credential(Some(CredentialRef::random())));
    f.to::<SshProtocolProfile>(ShellMessage::Save);
    assert!(
        !f.pane.is_confirming(),
        "its one user sets its own credential"
    );
    assert_eq!(
        f.shell::<SshProtocolProfile>().notice(),
        Some(&Notice::Saved)
    );

    f.edit::<SshProtocolProfile>(Edit::Protocol(ProtocolEdit::Ssh(SshEdit::Username(
        "ops".to_owned(),
    ))));
    f.to::<SshProtocolProfile>(ShellMessage::Save);
    assert!(!f.pane.is_confirming(), "a user name is not a risky unit");
    assert_eq!(
        f.shell::<SshProtocolProfile>().notice(),
        Some(&Notice::Saved)
    );
}

#[test]
fn the_tab_reports_what_it_wrote_per_protocol() {
    let mut f = fixture();
    let ssh = f.create::<SshProtocolProfile>("A");
    f.to::<SshProtocolProfile>(ShellMessage::ToggleDefault);
    let vnc = f.create::<VncProtocolProfile>("B");
    f.to::<VncProtocolProfile>(ShellMessage::Delete);
    f.to::<VncProtocolProfile>(ShellMessage::ConfirmDelete);

    let change = |protocol, change| ProtocolChange { protocol, change };
    assert_eq!(
        f.pane.take_changes(),
        [
            change(ProfileProtocol::Ssh, StoredChange::Saved(ssh)),
            change(ProfileProtocol::Ssh, StoredChange::Default(Some(ssh))),
            change(ProfileProtocol::Vnc, StoredChange::Saved(vnc)),
            change(ProfileProtocol::Vnc, StoredChange::Deleted(vnc)),
        ]
    );
    assert!(f.pane.take_changes().is_empty(), "reported once");
}

#[test]
fn the_census_counts_the_users_of_a_profile_and_who_inherits_each_unit() {
    let dir = tempfile::tempdir().expect("tempdir");
    let profile = SshProtocolProfile::empty("P".to_owned());
    let mut sets_hop = session("sets-hop", Some(profile.id));
    *sets_hop.protocol.proxy_mut().expect("network") =
        Some(ProxyChoice::Via(ProxyRef::http("proxy.lab", 3128, None)));
    save_profile(&dir, &profile);
    save_sessions(
        &dir,
        &[
            &sets_hop,
            &session("named", Some(profile.id)),
            &session("default", None),
        ],
    );

    let census = Census::read(dir.path(), ProfileProtocol::Ssh, profile.id, &[]);

    assert_eq!(census.count(false), 2);
    assert_eq!(census.count(true), 3, "with the default path");
    assert_eq!(census.inheriting(&[RiskUnit::ConnectThrough], false), 1);
    assert_eq!(census.inheriting(&[RiskUnit::ConnectThrough], true), 2);
    assert_eq!(census.inheriting(&[], true), 0);
    assert_eq!(
        Census::read(dir.path(), ProfileProtocol::Telnet, profile.id, &[]).count(true),
        0,
        "another protocol's sessions do not count"
    );
}

/// The text of every text field of a view.
struct Inputs(Vec<String>);

impl Operation for Inputs {
    fn text_input(
        &mut self,
        _: Option<&WidgetId>,
        _: Rectangle,
        state: &mut dyn iced::advanced::widget::operation::text_input::TextInput,
    ) {
        self.0.push(state.text().to_owned());
    }

    fn traverse(&mut self, operate: &mut dyn FnMut(&mut dyn Operation)) {
        operate(self);
    }
}

fn inputs<M>(view: Element<'_, M>) -> Vec<String> {
    let mut inputs = Inputs(Vec::new());
    Probe::new(view).operate(&mut inputs);
    inputs.0
}

const TERMINAL_ROWS: [&str; 3] = [
    strings::EDITOR_LABEL_CURSOR_BLINK,
    strings::EDITOR_LABEL_TEXT_BLINK,
    strings::EDITOR_LABEL_SCROLLBACK,
];

/// Opens a profile of `K` that sets the cursor blink, text blink and scrollback units, resets
/// the scrollback unit and saves: the rows show the stored values and the reset reaches the
/// stored profile.
fn blink_and_scrollback_round_trip<K: Kind>() {
    let mut f = fixture();
    let id = f.create::<K>("Quiet");
    let mut profile = f.stored::<K>(id);
    let units = profile.terminal_mut().expect("a terminal protocol");
    units.cursor_blink = Some(false);
    units.text_blink = Some(false);
    units.scrollback_lines = Some(500);
    save_profile(&f.dir, &profile);
    let mut f = fixture_in(f.dir, FieldPolicy::default());
    f.send(ProtocolMessage::Protocol(K::PROTOCOL));
    f.to::<K>(ShellMessage::Select(id));
    f.expand::<K>();

    let shown = texts(f.pane.view());
    for label in TERMINAL_ROWS {
        assert!(
            shown.contains(&label.to_owned()),
            "{:?} {label}",
            K::PROTOCOL
        );
    }
    assert!(
        inputs(f.pane.view()).contains(&"500".to_owned()),
        "{:?}: the stored lines",
        K::PROTOCOL
    );
    let resets = shown
        .iter()
        .filter(|text| *text == strings::EDITOR_RESET_INHERITED)
        .count();
    assert!(resets >= 3, "{:?}: a reset per set unit", K::PROTOCOL);

    f.edit::<K>(Edit::Inherit(FieldId::TerminalScrollback));
    f.to::<K>(ShellMessage::Save);

    assert!(
        f.shell::<K>().problems().is_empty(),
        "{:?}",
        f.shell::<K>().problems()
    );
    let saved = f.stored::<K>(id);
    let units = saved.terminal().expect("a terminal protocol");
    assert_eq!(units.scrollback_lines, None, "{:?}", K::PROTOCOL);
    assert_eq!(
        units.cursor_blink,
        Some(false),
        "{:?}: untouched",
        K::PROTOCOL
    );
    assert_eq!(
        units.text_blink,
        Some(false),
        "{:?}: untouched",
        K::PROTOCOL
    );
}

#[test]
fn the_terminal_profile_editors_show_the_blink_and_scrollback_rows() {
    blink_and_scrollback_round_trip::<SshProtocolProfile>();
    blink_and_scrollback_round_trip::<TelnetProtocolProfile>();
    blink_and_scrollback_round_trip::<SerialProtocolProfile>();
    blink_and_scrollback_round_trip::<LocalShellProtocolProfile>();
}

/// Opens a profile of `K` that sets the font size and the bold weight, edits the family and the
/// line height, resets the size and saves: the typography units reach the stored profile and a
/// reset one is not written.
fn typography_round_trip<K: Kind>() {
    let mut f = fixture();
    let id = f.create::<K>("Large");
    let mut profile = f.stored::<K>(id);
    let units = profile.typography_unit_mut().expect("a terminal protocol");
    units.font_size = Some(18.0);
    units.bold_uses_bold_weight = Some(false);
    save_profile(&f.dir, &profile);
    let mut f = fixture_in(f.dir, FieldPolicy::default());
    f.send(ProtocolMessage::Protocol(K::PROTOCOL));
    f.to::<K>(ShellMessage::Select(id));
    f.expand::<K>();

    let shown = texts(f.pane.view());
    for label in [
        strings::EDITOR_GROUP_TYPOGRAPHY,
        strings::EDITOR_LABEL_FONT_FAMILY,
        strings::EDITOR_LABEL_LETTER_SPACING,
    ] {
        assert!(
            shown.contains(&label.to_owned()),
            "{:?} {label}",
            K::PROTOCOL
        );
    }
    assert!(
        inputs(f.pane.view()).contains(&"18".to_owned()),
        "{:?}: the stored size",
        K::PROTOCOL
    );

    f.edit::<K>(Edit::Terminal(TerminalEdit::FontFamily(
        transitus_core::model::FontFamily::new("Fira Code"),
    )));
    f.edit::<K>(Edit::Terminal(TerminalEdit::LineHeight("1.5".to_owned())));
    f.edit::<K>(Edit::Inherit(FieldId::TerminalFontSize));
    f.to::<K>(ShellMessage::Save);

    assert!(
        f.shell::<K>().problems().is_empty(),
        "{:?}: {:?}",
        K::PROTOCOL,
        f.shell::<K>().problems()
    );
    let mut saved = f.stored::<K>(id);
    let units = saved.typography_unit_mut().expect("a terminal protocol");
    assert_eq!(units.font_family.as_str(), "Fira Code", "{:?}", K::PROTOCOL);
    assert_eq!(units.line_height, Some(1.5), "{:?}", K::PROTOCOL);
    assert_eq!(units.font_size, None, "{:?}: reset", K::PROTOCOL);
    assert_eq!(
        units.bold_uses_bold_weight,
        Some(false),
        "{:?}: untouched",
        K::PROTOCOL
    );
}

#[test]
fn the_terminal_profile_editors_set_and_clear_the_typography_units() {
    typography_round_trip::<SshProtocolProfile>();
    typography_round_trip::<TelnetProtocolProfile>();
    typography_round_trip::<SerialProtocolProfile>();
    typography_round_trip::<LocalShellProtocolProfile>();
}

#[test]
fn a_profile_with_no_typography_names_settings_as_the_inherited_source() {
    let settings = transitus_core::settings::TypographySettings {
        terminal_font_size: 20.0,
        ..Default::default()
    };
    let policy = FieldPolicy::default().with_baseline(PolicyBaseline {
        app_typography: Some(transitus_core::model::TypographyGroupSettings::of(
            &settings,
        )),
        ..PolicyBaseline::default()
    });
    let mut f = fixture_in(tempfile::tempdir().expect("tempdir"), policy);
    f.send(ProtocolMessage::Protocol(SshProtocolProfile::PROTOCOL));
    f.to::<SshProtocolProfile>(ShellMessage::New);
    f.expand::<SshProtocolProfile>();

    let shown = texts(f.pane.view());

    assert!(
        shown.contains(&strings::editor_inherited_caption(
            "20",
            &transitus_core::profiles::protocol::FieldSource::AppSettings
        )),
        "{shown:?}"
    );
}

#[test]
fn the_other_protocol_profile_editors_have_no_typography_rows() {
    fn rows_of<K: Kind>() -> Vec<String> {
        let mut f = fixture();
        f.send(ProtocolMessage::Protocol(K::PROTOCOL));
        f.to::<K>(ShellMessage::New);
        f.expand::<K>();
        texts(f.pane.view())
    }
    for shown in [
        rows_of::<RdpProtocolProfile>(),
        rows_of::<VncProtocolProfile>(),
        rows_of::<FtpProtocolProfile>(),
        rows_of::<SftpProtocolProfile>(),
        rows_of::<ScpProtocolProfile>(),
    ] {
        assert!(
            !shown.contains(&strings::EDITOR_LABEL_FONT_SIZE.to_owned()),
            "{shown:?}"
        );
    }
}

#[test]
fn the_local_shell_pane_lists_the_built_in_saves_its_terminal_group_and_has_no_host_rows() {
    let mut f = fixture();
    let id = f.create::<LocalShellProtocolProfile>("Quiet");
    let builtin = ProfileProtocol::LocalShell.builtin_id();

    let entries: Vec<_> = f
        .shell::<LocalShellProtocolProfile>()
        .entries()
        .iter()
        .map(|entry| (entry.id, entry.builtin))
        .collect();
    assert!(entries.contains(&(builtin, true)), "{entries:?}");
    assert!(entries.contains(&(id, false)), "{entries:?}");

    let mut profile = f.stored::<LocalShellProtocolProfile>(id);
    profile.terminal.cursor_blink = Some(false);
    save_profile(&f.dir, &profile);
    let mut f = fixture_in(f.dir, FieldPolicy::default());
    f.send(ProtocolMessage::Protocol(ProfileProtocol::LocalShell));
    f.to::<LocalShellProtocolProfile>(ShellMessage::Select(id));
    f.edit::<LocalShellProtocolProfile>(Edit::Inherit(FieldId::TerminalScrollback));
    f.to::<LocalShellProtocolProfile>(ShellMessage::Save);

    let saved = f.stored::<LocalShellProtocolProfile>(id);
    assert_eq!(
        saved.terminal.cursor_blink,
        Some(false),
        "the terminal group is written"
    );
    assert!(
        f.dir.path().join("profiles/protocol/local-shell").is_dir(),
        "the profile is stored under the local shell directory"
    );
    f.expand::<LocalShellProtocolProfile>();
    let shown = texts(f.pane.view());
    for hidden in [
        strings::EDITOR_LABEL_PORT,
        strings::EDITOR_LABEL_CREDENTIAL,
        strings::EDITOR_LABEL_JUMP,
        strings::EDITOR_LABEL_KEEPALIVE_PROFILE,
    ] {
        assert!(!shown.contains(&hidden.to_owned()), "{hidden}: {shown:?}");
    }
    assert!(
        shown.contains(&strings::EDITOR_GROUP_TAB_TITLE.to_owned()),
        "{shown:?}"
    );
}

#[test]
fn a_default_local_shell_profile_banner_says_it_applies_to_local_shell_sessions() {
    let mut f = fixture();
    let id = f.create::<LocalShellProtocolProfile>("Mine");
    f.to::<LocalShellProtocolProfile>(ShellMessage::ToggleDefault);

    let shown = texts(f.pane.view());

    assert_eq!(f.default_of::<LocalShellProtocolProfile>(), Some(id));
    assert!(
        shown.contains(&strings::protocol_profile_applies(
            ProfileProtocol::LocalShell
        )),
        "{shown:?}"
    );
}

#[test]
fn the_other_protocol_profile_editors_have_no_blink_or_scrollback_row() {
    fn rows_of<K: Kind>() -> Vec<String> {
        let mut f = fixture();
        f.send(ProtocolMessage::Protocol(K::PROTOCOL));
        f.to::<K>(ShellMessage::New);
        f.expand::<K>();
        texts(f.pane.view())
    }
    let shown = [
        rows_of::<RdpProtocolProfile>(),
        rows_of::<VncProtocolProfile>(),
        rows_of::<FtpProtocolProfile>(),
        rows_of::<SftpProtocolProfile>(),
        rows_of::<ScpProtocolProfile>(),
    ];

    for shown in shown {
        for label in TERMINAL_ROWS {
            assert!(!shown.contains(&label.to_owned()), "{label}");
        }
    }
    let ssh = rows_of::<SshProtocolProfile>();
    for label in TERMINAL_ROWS {
        assert!(ssh.contains(&label.to_owned()), "{label}");
    }
}

/// The admin policy's SSH profile "Jump": port 2200 and agent forwarding on.
fn provided_jump() -> (
    transitus_core::settings::ProvidedProfiles,
    ProtocolProfileId,
) {
    let (profile, _) = transitus_core::settings::ProvidedProfile::from_text(
        "{ protocol = \"ssh\", id = \"0b9c1f9e-5a4d-4e43-9b0e-2f7c1d6a9e01\", name = \"Jump\", \
         endpoint = { port = 2200 }, ssh_extras = { agent_forwarding = true } }",
    )
    .expect("parses");
    let id = profile.id();
    let mut provided = transitus_core::settings::ProvidedProfiles::default();
    provided.admit(profile).expect("admitted");
    (provided, id)
}

/// The tab with `provided` as the admin policy's profiles.
fn fixture_providing(
    provided: transitus_core::settings::ProvidedProfiles,
    policy: FieldPolicy,
) -> Fixture {
    let dir = tempfile::tempdir().expect("tempdir");
    let offers = PaneOffers {
        policy,
        provided: Arc::new(provided),
        ..PaneOffers::default()
    };
    let mut pane = ProtocolPane::open(dir.path(), &offers).expect("open");
    pane.read_now();
    Fixture { dir, pane }
}

#[test]
fn a_managed_profile_is_listed_frozen_with_its_banner_and_its_duplicate_edits() {
    use crate::credential_origin::probe::texts;

    let (provided, jump) = provided_jump();
    let mut f = fixture_providing(provided, FieldPolicy::default());
    let entry = f
        .shell::<SshProtocolProfile>()
        .entries()
        .iter()
        .find(|entry| entry.id == jump)
        .cloned()
        .expect("listed");
    assert!(entry.managed && !entry.builtin);

    f.to::<SshProtocolProfile>(ShellMessage::Select(jump));
    assert!(f.shell::<SshProtocolProfile>().is_read_only());
    let shown = texts(f.shell::<SshProtocolProfile>().view());
    assert!(
        shown
            .iter()
            .any(|line| line == strings::PROFILES_MANAGED_BANNER),
        "{shown:?}"
    );
    assert!(
        shown.iter().any(|line| line == "Jump (managed)"),
        "{shown:?}"
    );
    assert!(
        !shown
            .iter()
            .any(|line| line == strings::PROFILES_BUILTIN_BANNER)
    );
    assert_eq!(
        f.editor::<SshProtocolProfile>()
            .form()
            .field_state(FieldId::Port),
        RowState::Fixed
    );

    f.to::<SshProtocolProfile>(ShellMessage::Name("Renamed".to_owned()));
    f.edit::<SshProtocolProfile>(Edit::Port("2222".to_owned()));
    f.to::<SshProtocolProfile>(ShellMessage::Save);
    f.to::<SshProtocolProfile>(ShellMessage::Delete);
    f.to::<SshProtocolProfile>(ShellMessage::ConfirmDelete);
    assert!(!f.shell::<SshProtocolProfile>().is_dirty());
    let stored = ProfileStore::<SshProtocolProfile>::open(f.dir.path())
        .expect("store")
        .list()
        .expect("list");
    assert!(
        stored.iter().all(|entry| entry.builtin),
        "nothing was written: {stored:?}"
    );

    f.to::<SshProtocolProfile>(ShellMessage::Duplicate);
    assert!(!f.shell::<SshProtocolProfile>().is_read_only());
    f.to::<SshProtocolProfile>(ShellMessage::Save);
    let copy = f.id_of::<SshProtocolProfile>("Jump copy");
    assert_ne!(copy, jump);
    let saved = f.stored::<SshProtocolProfile>(copy);
    assert_eq!(saved.endpoint.port, Some(2200), "the same units");
    assert_eq!(saved.ssh_extras.agent_forwarding, Some(true));
}

#[test]
fn a_copy_of_a_managed_profile_that_sets_a_locked_unit_is_refused_on_save() {
    let locked = LockedFields {
        ssh_agent_forwarding: true,
        ..LockedFields::default()
    };
    let policy = FieldPolicy::from_settings(&locked, SessionLogPolicy::unrestricted());
    let (provided, jump) = provided_jump();
    let mut f = fixture_providing(provided, policy);

    f.to::<SshProtocolProfile>(ShellMessage::Select(jump));
    f.to::<SshProtocolProfile>(ShellMessage::Duplicate);
    f.to::<SshProtocolProfile>(ShellMessage::Save);

    assert_eq!(
        f.shell::<SshProtocolProfile>().problems(),
        [Problem::Editor(strings::editor_locked_change(
            LockedSessionField::SshAgentForwarding
        ))]
    );
    assert!(f.shell::<SshProtocolProfile>().is_new(), "not saved");
}

/// Opens a profile of `K` that keeps 500 lines under a cap of 10,000: the row names the cap, a
/// larger value is refused on save and the cap itself saves.
fn scrollback_cap_round_trip<K: Kind>() {
    let mut f = fixture();
    let id = f.create::<K>("Quiet");
    let mut profile = f.stored::<K>(id);
    profile.terminal_mut().expect("a terminal").scrollback_lines = Some(500);
    save_profile(&f.dir, &profile);
    let policy = FieldPolicy::default().with_scrollback_cap(Some(10_000));
    let mut f = fixture_in(f.dir, policy);
    f.send(ProtocolMessage::Protocol(K::PROTOCOL));
    f.to::<K>(ShellMessage::Select(id));
    f.expand::<K>();
    assert!(texts(f.pane.view()).contains(&strings::editor_scrollback_cap(10_000)));

    f.edit::<K>(Edit::Terminal(TerminalEdit::Scrollback("15000".to_owned())));
    f.to::<K>(ShellMessage::Save);

    let refusal = strings::form_error(ErrorKind::ScrollbackAboveCap).to_owned();
    assert!(texts(f.pane.view()).contains(&refusal), "{:?}", K::PROTOCOL);
    let kept = f.stored::<K>(id);
    assert_eq!(
        kept.terminal().expect("a terminal").scrollback_lines,
        Some(500)
    );

    f.edit::<K>(Edit::Terminal(TerminalEdit::Scrollback("10000".to_owned())));
    f.to::<K>(ShellMessage::Save);
    let saved = f.stored::<K>(id);
    assert_eq!(
        saved.terminal().expect("a terminal").scrollback_lines,
        Some(10_000)
    );
}

#[test]
fn a_profile_editor_names_the_scrollback_cap_and_refuses_a_larger_value() {
    scrollback_cap_round_trip::<SshProtocolProfile>();
    scrollback_cap_round_trip::<SerialProtocolProfile>();
}

fn transfer_limit_round_trip<K: Kind>(kind: TabKind, stored: fn(&K) -> Option<TransferLimit>) {
    let mut f = fixture();
    let id = f.create::<K>("Busy");
    f.form::<K>(session_editor::Message::Tab(Tab::Protocol(kind)));
    f.expand::<K>();
    assert!(
        texts(f.pane.view()).contains(&strings::EDITOR_LABEL_TRANSFER_LIMIT.to_owned()),
        "{:?}",
        K::PROTOCOL
    );

    f.edit::<K>(Edit::Protocol(ProtocolEdit::Transfer(
        TransferLimit::Unlimited,
    )));
    f.to::<K>(ShellMessage::Save);

    assert_eq!(
        stored(&f.stored::<K>(id)),
        Some(TransferLimit::Unlimited),
        "{:?}",
        K::PROTOCOL
    );
}

#[test]
fn the_protocol_profile_editor_stores_the_transfer_limit() {
    transfer_limit_round_trip::<SshProtocolProfile>(TabKind::Ssh, |p| p.transfer.transfer_limit);
    transfer_limit_round_trip::<SftpProtocolProfile>(TabKind::Sftp, |p| p.transfer.transfer_limit);
    transfer_limit_round_trip::<ScpProtocolProfile>(TabKind::Scp, |p| p.transfer.transfer_limit);
    transfer_limit_round_trip::<FtpProtocolProfile>(TabKind::Ftp, |p| p.transfer.transfer_limit);
}
