use transitus_core::model::{ProtocolConfig, SshAuthMethod, SshConfigProfileId};

use super::super::protocol_tabs::{SerialEdit, SshEdit, TelnetEdit};
use super::*;

struct Refs(FolderId);

impl References for Refs {
    fn has_folder(&self, id: FolderId) -> bool {
        id == self.0
    }
    fn has_session(&self, _: SessionId) -> bool {
        false
    }
}

fn filled(folder: FolderId) -> SessionForm {
    let mut form = SessionForm::new_session(Some(folder), FieldPolicy::default());
    form.edit(Edit::Name("core".to_owned())).expect("name");
    form.edit(Edit::Host("10.0.0.1".to_owned())).expect("host");
    form
}

#[test]
fn a_new_form_is_clean_until_something_is_edited() {
    let mut form = SessionForm::new_session(None, FieldPolicy::default());
    assert!(!form.is_dirty());

    form.edit(Edit::Name("x".to_owned())).expect("edit");
    assert!(form.is_dirty());

    form.edit(Edit::Name(String::new())).expect("edit back");
    assert!(!form.is_dirty(), "putting the value back is not a change");
}

#[test]
fn editing_the_description_or_notes_makes_the_form_dirty_and_putting_it_back_clears_it() {
    let session = filled(FolderId::random()).new_session_record();
    let mut form = SessionForm::from_session(&session, FieldPolicy::default());
    assert!(!form.is_dirty());

    form.edit(Edit::Notes("line one\nline two".to_owned()))
        .expect("notes");
    assert!(form.is_dirty());
    form.edit(Edit::Notes(String::new())).expect("notes back");
    assert!(!form.is_dirty());

    form.edit(Edit::Description("Core switch".to_owned()))
        .expect("description");
    assert!(form.is_dirty());
}

#[test]
fn a_description_never_holds_a_line_break() {
    let mut form = filled(FolderId::random());

    form.edit(Edit::Description("rack 4\r\nspare".to_owned()))
        .expect("description");

    assert_eq!(form.general().description, "rack 4  spare");
}

#[test]
fn the_description_and_notes_reach_a_new_session_record() {
    let mut form = filled(FolderId::random());
    form.edit(Edit::Description(" Core switch ".to_owned()))
        .expect("description");
    form.edit(Edit::Notes("Rack 4\nsecond line".to_owned()))
        .expect("notes");

    let session = form.new_session_record();

    assert_eq!(session.description, "Core switch");
    assert_eq!(session.notes, "Rack 4\nsecond line");
}

#[test]
fn a_form_missing_its_name_and_host_does_not_validate() {
    let folder = FolderId::random();
    let form = SessionForm::new_session(Some(folder), FieldPolicy::default());

    let fields: Vec<FieldId> = form
        .validate(&Refs(folder))
        .iter()
        .map(|e| e.field)
        .collect();

    assert_eq!(fields, vec![FieldId::Name, FieldId::Host]);
}

#[test]
fn the_general_tab_is_reported_before_the_protocol_tab() {
    let folder = FolderId::random();
    let mut form = SessionForm::new_session(Some(folder), FieldPolicy::default());
    form.edit(Edit::Kind(ProtocolKind::Serial)).expect("kind");

    let fields: Vec<FieldId> = form
        .validate(&Refs(folder))
        .iter()
        .map(|e| e.field)
        .collect();

    assert_eq!(fields, vec![FieldId::Name, FieldId::SerialDevice]);
}

#[test]
fn a_locked_field_refuses_edits_and_stays_out_of_the_saved_session() {
    let folder = FolderId::random();
    let mut form = SessionForm::new_session(Some(folder), FieldPolicy::locking([FieldId::Host]));
    assert_eq!(form.field_state(FieldId::Host), RowState::AdminLocked);
    assert_eq!(form.field_state(FieldId::Name), RowState::Editable);

    let refused = form.edit(Edit::Host("evil.example".to_owned()));
    form.edit(Edit::Name("core".to_owned())).expect("name");
    let session = form.new_session_record();

    assert_eq!(refused, Err(Rejected(FieldId::Host)));
    assert_eq!(form.general().host, "", "the draft did not change");
    assert_eq!(session.name, "core");
    let ProtocolConfig::Ssh(config) = &session.protocol else {
        panic!("ssh config");
    };
    assert_eq!(config.host, "", "the locked field is not in the payload");
}

#[test]
fn the_admin_proxy_lock_locks_the_jump_host() {
    let policy = FieldPolicy::from_settings(
        &LockedFields {
            proxy: true,
            ..LockedFields::default()
        },
        SessionLogPolicy::unrestricted(),
    );

    assert!(!policy.allows(FieldId::Jump));
    assert!(policy.allows(FieldId::Host));
    let open =
        FieldPolicy::from_settings(&LockedFields::default(), SessionLogPolicy::unrestricted());
    assert!(open.allows(FieldId::Jump));
}

#[test]
fn the_protocol_of_a_profile_is_fixed_and_that_of_a_saved_session_is_not() {
    let profile = transitus_core::model::SshProtocolProfile::empty("Lab".to_owned());
    let mut profile_form = SessionForm::for_profile(&profile, FieldPolicy::default());
    assert_eq!(profile_form.field_state(FieldId::Protocol), RowState::Fixed);

    let refused = profile_form.edit(Edit::Kind(ProtocolKind::Telnet));

    assert_eq!(refused, Err(Rejected(FieldId::Protocol)));
    assert_eq!(profile_form.kind(), ProtocolKind::Ssh);

    let session = filled(FolderId::random()).new_session_record();
    let mut form = SessionForm::from_session(&session, FieldPolicy::default());
    assert_eq!(form.field_state(FieldId::Protocol), RowState::Editable);
    form.edit(Edit::Kind(ProtocolKind::Telnet)).expect("telnet");
    assert_eq!(form.kind(), ProtocolKind::Telnet);
}

#[test]
fn switching_a_saved_session_starts_every_protocol_field_over_but_a_new_one_keeps_them() {
    let mut saved = SessionForm::from_session(
        &filled(FolderId::random()).new_session_record(),
        FieldPolicy::default(),
    );
    saved.edit(Edit::Port("2222".to_owned())).expect("port");
    saved
        .edit(Edit::Protocol(ProtocolEdit::Ssh(SshEdit::Auth(
            SshAuthMethod::Agent,
        ))))
        .expect("auth");
    saved
        .edit(Edit::Terminal(TerminalEdit::WordDelimiters("|".to_owned())))
        .expect("delimiters");
    saved
        .edit(Edit::Kind(ProtocolKind::Telnet))
        .expect("telnet");
    assert_eq!(saved.general().port, None);
    assert_eq!(saved.general().terminal.word_delimiters(), None);
    assert_eq!(saved.protocols(), &ProtocolForms::default());
    saved.edit(Edit::Kind(ProtocolKind::Ssh)).expect("ssh");
    assert_eq!(
        saved.protocols(),
        &ProtocolForms::default(),
        "going back does not bring the old values back"
    );

    let mut new = filled(FolderId::random());
    new.edit(Edit::Port("2222".to_owned())).expect("port");
    new.edit(Edit::Kind(ProtocolKind::Telnet)).expect("telnet");
    assert_eq!(new.general().port.as_deref(), Some("2222"));
}

#[test]
fn switching_the_protocol_and_back_keeps_every_entered_value() {
    let folder = FolderId::random();
    let mut form = filled(folder);
    form.edit(Edit::Protocol(ProtocolEdit::Ssh(SshEdit::Auth(
        SshAuthMethod::Agent,
    ))))
    .expect("auth");
    form.edit(Edit::Kind(ProtocolKind::Serial)).expect("serial");
    form.edit(Edit::Protocol(ProtocolEdit::Serial(SerialEdit::Device(
        "COM7".to_owned(),
    ))))
    .expect("device");
    form.edit(Edit::Kind(ProtocolKind::Telnet)).expect("telnet");
    form.edit(Edit::Protocol(ProtocolEdit::Telnet(
        TelnetEdit::TerminalType("vt100".to_owned()),
    )))
    .expect("terminal type");

    form.edit(Edit::Kind(ProtocolKind::Ssh)).expect("ssh again");

    assert_eq!(form.general().name, "core");
    assert_eq!(form.general().host, "10.0.0.1");
    assert_eq!(form.protocols().ssh.auth_method, SshAuthMethod::Agent);
    assert_eq!(form.protocols().serial.device, "COM7");
    assert_eq!(form.protocols().telnet.terminal_type, "vt100");
}

#[test]
fn a_new_session_record_holds_the_general_and_protocol_fields() {
    let folder = FolderId::random();
    let mut form = filled(folder);
    form.edit(Edit::Port("2222".to_owned())).expect("port");
    let profile = SshConfigProfileId::random();
    form.edit(Edit::Protocol(ProtocolEdit::Ssh(SshEdit::Profile(Some(
        profile,
    )))))
    .expect("profile");

    let session = form.new_session_record();

    assert_eq!(session.id, form.id());
    assert_eq!(session.folder, Some(folder));
    assert_eq!(session.name, "core");
    let ProtocolConfig::Ssh(config) = &session.protocol else {
        panic!("ssh config");
    };
    assert_eq!(config.host, "10.0.0.1");
    assert_eq!(config.port, Some(2222));
    assert_eq!(config.algorithm_profile, Some(profile));
}

#[test]
fn choosing_use_default_for_a_profile_stores_no_override() {
    let folder = FolderId::random();
    let mut form = filled(folder);
    let profile = SshConfigProfileId::random();
    form.edit(Edit::Protocol(ProtocolEdit::Ssh(SshEdit::Profile(Some(
        profile,
    )))))
    .expect("profile");
    let mut session = form.new_session_record();
    assert_eq!(ssh_profile(&session), Some(profile));

    let mut form = SessionForm::from_session(&session, FieldPolicy::default());
    form.edit(Edit::Protocol(ProtocolEdit::Ssh(SshEdit::Profile(None))))
        .expect("use default");
    form.apply_to(&mut session);

    assert_eq!(ssh_profile(&session), None);
}

#[test]
fn the_ftp_port_follows_the_security_while_inherited_and_a_typed_port_wins() {
    use transitus_core::model::FtpSecurity;

    use super::super::protocol_tabs::FtpEdit;

    let security = |form: &mut SessionForm, value| {
        form.edit(Edit::Protocol(ProtocolEdit::Ftp(FtpEdit::Security(value))))
            .expect("security");
    };
    let port = |form: &SessionForm| form.resolution().port().expect("a port").value;
    let mut form = filled(FolderId::random());
    form.edit(Edit::Kind(ProtocolKind::Ftp)).expect("ftp");
    assert_eq!(form.general().port, None, "inherited");

    security(&mut form, FtpSecurity::ImplicitTls);
    assert_eq!(port(&form), 990);
    security(&mut form, FtpSecurity::Plain);
    assert_eq!(port(&form), 21);
    let session = form.new_session_record();
    let ProtocolConfig::Ftp(config) = &session.protocol else {
        panic!("ftp config");
    };
    assert_eq!(config.port, None, "an inherited port is not stored");

    form.edit(Edit::Port("2121".to_owned())).expect("port");
    security(&mut form, FtpSecurity::ImplicitTls);
    assert_eq!(port(&form), 2121, "a typed port stays");

    let session = form.new_session_record();
    let ProtocolConfig::Ftp(config) = &session.protocol else {
        panic!("ftp config");
    };
    assert_eq!(
        (config.host.as_str(), config.port, config.security),
        ("10.0.0.1", Some(2121), Some(FtpSecurity::ImplicitTls))
    );
    assert_eq!(session.protocol.kind_label(), "FTPS");
}

#[test]
fn a_new_sftp_or_scp_session_is_stored_with_the_ssh_connection_settings() {
    for (kind, label) in [(ProtocolKind::Sftp, "SFTP"), (ProtocolKind::Scp, "SCP")] {
        let mut form = filled(FolderId::random());
        form.edit(Edit::Protocol(ProtocolEdit::Ssh(SshEdit::Auth(
            SshAuthMethod::Agent,
        ))))
        .expect("auth");
        form.edit(Edit::Kind(kind)).expect("kind");

        let session = form.new_session_record();

        assert_eq!(session.protocol.kind_label(), label);
        let config = session.protocol.ssh().expect("ssh settings");
        assert_eq!((config.host.as_str(), config.port), ("10.0.0.1", None));
        assert_eq!(config.auth_method, Some(SshAuthMethod::Agent));
        assert_eq!(session.terminal, TerminalSettings::default());
    }
}

fn ssh_profile(session: &Session) -> Option<SshConfigProfileId> {
    match &session.protocol {
        ProtocolConfig::Ssh(config) => config.algorithm_profile,
        other => panic!("expected ssh, found {other:?}"),
    }
}
