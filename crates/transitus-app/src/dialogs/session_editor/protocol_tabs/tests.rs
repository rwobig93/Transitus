use transitus_core::model::{RdpChannelSettings, TransferLimit};

use super::*;

fn none() -> FieldPolicy {
    FieldPolicy::default()
}

#[test]
fn every_protocol_has_a_blank_config_of_its_own_kind_and_port() {
    for kind in ProtocolKind::ALL {
        let config = blank_config(kind);

        assert_eq!(ProtocolKind::of(&config), kind);
    }
    let ProtocolConfig::Telnet(telnet) = blank_config(ProtocolKind::Telnet) else {
        panic!("telnet config");
    };
    assert_eq!(telnet.port, Some(23));
    assert_eq!(blank_config(ProtocolKind::Sftp).endpoint(), Some(("", 22)));
    assert_eq!(blank_config(ProtocolKind::Scp).endpoint(), Some(("", 22)));
    assert_eq!(blank_config(ProtocolKind::Ftp).endpoint(), Some(("", 21)));
}

#[test]
fn a_file_session_over_ssh_saves_the_connection_rows_and_keeps_the_terminal_ones() {
    let mut stored = SshSessionConfig {
        transfer_mode: Some(TransferMode::Scp),
        ..blank_ssh(22)
    };
    stored.options.agent_forwarding = Some(true);
    for wrap in [ProtocolConfig::Sftp, ProtocolConfig::Scp] {
        let mut forms = ProtocolForms::from_config(&wrap(stored.clone()));
        forms.edit(ProtocolEdit::Ssh(SshEdit::Auth(SshAuthMethod::Agent)));
        forms.edit(ProtocolEdit::Ssh(SshEdit::Transfer(TransferMode::Sftp)));
        forms.edit(ProtocolEdit::Ssh(SshEdit::Forwarding(
            ForwardingEdit::Agent(false),
        )));

        let mut config = wrap(stored.clone());
        forms.apply(&mut config, &none());

        let saved = config.ssh().expect("an ssh connection");
        assert_eq!(saved.auth_method, Some(SshAuthMethod::Agent));
        assert_eq!(saved.transfer_mode, Some(TransferMode::Scp), "hidden, kept");
        assert!(saved.options.effective().agent_forwarding, "hidden, kept");
        assert_eq!(
            ProtocolKind::of(&config),
            ProtocolKind::of(&wrap(stored.clone()))
        );
    }
}

#[test]
fn the_sftp_tab_has_the_ssh_connection_rows_without_transfer_mode_and_forwarding() {
    use crate::dialogs::keys::harness::Ui;

    let session = SessionForm::new_session(None, FieldPolicy::default());
    let fields = FieldView::new(&session, &[]);
    let forms = ProtocolForms::default();
    let stops = |terminal| {
        Ui::new(ssh_view(
            &fields,
            &EditorContext::default(),
            &forms.ssh,
            &forms.transfer,
            terminal,
        ))
        .focusables()
        .len()
    };

    // The header of the Forwarding section, the transfer mode, add forward, agent forwarding and
    // X11 mode; both tabs keep the File transfer section with the transfers at once.
    assert_eq!(stops(false), stops(true) - 1 - 4);
}

/// The focusable count and laid-out height of the smart card sign-in row of a form with a
/// reader, built under `policy`.
fn sign_in_row_metrics(policy: FieldPolicy, sign_in: bool) -> (usize, f32) {
    use crate::dialogs::keys::harness::{Ui, natural_height};

    let session = SessionForm::new_session(None, policy);
    let fields = FieldView::new(&session, &[]);
    let form = RdpForm {
        smartcard: Unit::new(Some(Some("reader".into()))),
        smartcard_sign_in: sign_in,
        ..RdpForm::default()
    };
    let stops = Ui::new(rdp_smartcard_sign_in_rows(&fields, &form))
        .focusables()
        .len();
    let height = natural_height(rdp_smartcard_sign_in_rows(&fields, &form));
    (stops, height)
}

#[test]
fn a_locked_smart_card_sign_in_row_has_no_checkbox_and_shows_the_lock_note() {
    let locked = FieldPolicy::locking([FieldId::RdpSmartCardSignIn]);
    let (editable_stops, editable_height) = sign_in_row_metrics(none(), false);
    let (locked_stops, locked_height) = sign_in_row_metrics(locked, false);

    assert_eq!(editable_stops, 1, "the checkbox");
    assert_eq!(locked_stops, 0);
    assert!(
        locked_height > editable_height,
        "the lock note adds a line: {locked_height} vs {editable_height}"
    );
}

#[test]
fn the_nla_off_warning_shows_only_for_an_editable_sign_in_that_is_on() {
    let locked = || FieldPolicy::locking([FieldId::RdpSmartCardSignIn]);
    let (on_stops, on_height) = sign_in_row_metrics(none(), true);
    let (_, off_height) = sign_in_row_metrics(none(), false);
    let (_, locked_on_height) = sign_in_row_metrics(locked(), true);
    let (_, locked_off_height) = sign_in_row_metrics(locked(), false);

    assert_eq!(on_stops, 1);
    assert!(
        on_height > off_height,
        "the warning adds a line: {on_height} vs {off_height}"
    );
    assert_eq!(
        locked_on_height, locked_off_height,
        "a locked row never shows the warning"
    );
}

/// The height a warning adds when it sits framed under a row: the gap above it and its own
/// block, the text with the frame padding.
fn framed_warning_height(warning: &'static str) -> f32 {
    use crate::dialogs::keys::harness::natural_height;

    ROW_GAP + natural_height(framed(text(warning).style(text::danger)))
}

#[test]
fn the_nla_off_warning_is_framed_under_the_nla_row() {
    use crate::dialogs::keys::harness::natural_height;

    let session = SessionForm::new_session(None, none());
    let fields = FieldView::new(&session, &[]);
    let height = |nla| {
        let form = RdpForm {
            nla: Unit::new(Some(nla)),
            ..RdpForm::default()
        };
        natural_height(rdp_view(&fields, &form, &EditorContext::default()))
    };

    let added = height(false) - height(true);
    assert!(
        (added - framed_warning_height(strings::EDITOR_RDP_NLA_OFF)).abs() < 0.5,
        "the warning adds a gap and a framed block: {added}"
    );
}

#[test]
fn the_smart_card_warning_is_framed_under_the_reader_row() {
    use crate::dialogs::keys::harness::natural_height;

    let session = SessionForm::new_session(None, none());
    let fields = FieldView::new(&session, &[]);
    let height = |smartcard: Option<&str>| {
        let form = RdpForm {
            // Both rows are set, so the only difference is the warning.
            smartcard: Unit::new(Some(smartcard.map(Into::into))),
            ..RdpForm::default()
        };
        natural_height(rdp_smartcard_rows(&fields, &form, &[], false))
    };

    let added = height(Some("reader")) - height(None);
    assert!(
        (added - framed_warning_height(strings::EDITOR_RDP_SMARTCARD_WARNING)).abs() < 0.5,
        "the warning adds a gap and a framed block: {added}"
    );
}

#[test]
fn the_smart_card_sign_in_warning_is_framed_under_its_row() {
    let (_, on_height) = sign_in_row_metrics(none(), true);
    let (_, off_height) = sign_in_row_metrics(none(), false);

    let added = on_height - off_height;
    assert!(
        (added - framed_warning_height(strings::EDITOR_RDP_SMARTCARD_SIGN_IN_WARNING)).abs() < 0.5,
        "the warning adds a gap and a framed block: {added}"
    );
}

#[test]
fn the_ftp_draft_saves_security_username_and_passive_and_refuses_a_line_break() {
    let stored = FtpSessionConfig {
        host: "files".into(),
        credential: Some(transitus_core::model::CredentialRef::random().into()),
        ..FtpSessionConfig::default()
    };
    let mut forms = ProtocolForms::from_config(&ProtocolConfig::Ftp(stored.clone()));
    assert_eq!(
        forms.ftp,
        FtpForm {
            security: Unit::new(Some(FtpSecurity::ExplicitTls)),
            username: Unit::default(),
            passive: Unit::new(Some(true)),
        },
        "the stored units, all set"
    );
    forms.edit(ProtocolEdit::Ftp(FtpEdit::Security(
        FtpSecurity::ImplicitTls,
    )));
    forms.edit(ProtocolEdit::Ftp(FtpEdit::Username(" ops ".into())));
    forms.edit(ProtocolEdit::Ftp(FtpEdit::Passive(false)));

    let mut config = ProtocolConfig::Ftp(stored.clone());
    forms.apply(&mut config, &none());

    let expected = FtpSessionConfig {
        security: Some(FtpSecurity::ImplicitTls),
        username: Some("ops".into()),
        passive: Some(false),
        ..stored.clone()
    };
    assert_eq!(config, ProtocolConfig::Ftp(expected.clone()));
    assert!(forms.validate(ProtocolKind::Ftp, &none()).is_empty());

    forms.edit(ProtocolEdit::Ftp(FtpEdit::Username("ops\r\nDELE x".into())));
    assert_eq!(
        forms.validate(ProtocolKind::Ftp, &none()),
        [FormError::new(
            FieldId::FtpUsername,
            ErrorKind::FtpUsernameInvalid
        )]
    );
    forms.apply(&mut config, &none());
    assert_eq!(config, ProtocolConfig::Ftp(expected), "never written");

    let locked = FieldPolicy::locking([FieldId::FtpUsername]);
    assert!(forms.validate(ProtocolKind::Ftp, &locked).is_empty());
}

#[test]
fn the_ssh_draft_saves_the_login_name_for_ssh_sftp_and_scp_and_refuses_a_line_break() {
    let stored = SshSessionConfig {
        host: "files".into(),
        username: Some("old".into()),
        ..SshSessionConfig::default()
    };
    let wrappers = [
        ProtocolConfig::Ssh,
        ProtocolConfig::Sftp,
        ProtocolConfig::Scp,
    ];
    for wrap in wrappers {
        let mut forms = ProtocolForms::from_config(&wrap(stored.clone()));
        assert_eq!(forms.ssh.username, "old");
        forms.edit(ProtocolEdit::Ssh(SshEdit::Username(" ops ".into())));

        let mut config = wrap(stored.clone());
        forms.apply(&mut config, &none());
        assert_eq!(
            config.ssh().and_then(|c| c.username.as_deref()),
            Some("ops")
        );
        assert!(forms.validate(ProtocolKind::Ssh, &none()).is_empty());

        forms.edit(ProtocolEdit::Ssh(SshEdit::Username("  ".into())));
        forms.apply(&mut config, &none());
        assert_eq!(
            config.ssh().map(|c| c.username.clone()),
            Some(Some(String::new())),
            "a blank name is explicitly none"
        );

        forms.edit(ProtocolEdit::Ssh(SshEdit::Username("ops\r\nroot".into())));
        assert_eq!(
            forms.validate(ProtocolKind::Ssh, &none()),
            [FormError::new(
                FieldId::SshUsername,
                ErrorKind::SshUsernameInvalid
            )]
        );
        let mut config = wrap(stored.clone());
        forms.apply(&mut config, &none());
        assert_eq!(config, wrap(stored.clone()), "never written");

        let locked = FieldPolicy::locking([FieldId::SshUsername]);
        assert!(forms.validate(ProtocolKind::Ssh, &locked).is_empty());
        forms.edit(ProtocolEdit::Ssh(SshEdit::Username("other".into())));
        forms.apply(&mut config, &locked);
        assert_eq!(config, wrap(stored.clone()), "a locked field stays");
    }
}

#[test]
fn applying_a_draft_keeps_the_stored_fields_the_tab_does_not_edit() {
    let mut stored = SerialSessionConfig {
        port: "COM1".to_owned(),
        baud_rate: Some(9600),
        data_bits: Some(DataBits::Seven),
        parity: Some(Parity::Even),
        stop_bits: Some(StopBits::Two),
        flow_control: Some(FlowControl::Hardware),
        credential: Some(transitus_core::model::CredentialRef::random().into()),
    };
    let credential = stored.credential;
    let mut forms = ProtocolForms::from_config(&ProtocolConfig::Serial(stored.clone()));
    forms.edit(ProtocolEdit::Serial(SerialEdit::BaudRate(
        "57600".to_owned(),
    )));

    let mut config = ProtocolConfig::Serial(stored.clone());
    forms.apply(&mut config, &none());

    stored.baud_rate = Some(57_600);
    assert_eq!(config, ProtocolConfig::Serial(stored));
    assert_eq!(
        config.credential(),
        credential.and_then(|choice| choice.id())
    );
}

#[test]
fn a_locked_protocol_field_is_left_as_stored() {
    let stored = SshSessionConfig {
        host: "h".to_owned(),
        port: Some(22),
        auth_method: Some(SshAuthMethod::Agent),
        algorithm_profile: None,
        credential: None,
        proxy: None,
        transfer_mode: Some(transitus_core::model::TransferMode::default()),
        ..Default::default()
    };
    let mut forms = ProtocolForms::from_config(&ProtocolConfig::Ssh(stored.clone()));
    forms.edit(ProtocolEdit::Ssh(SshEdit::Auth(SshAuthMethod::Password)));
    let policy = FieldPolicy::locking([FieldId::SshAuthMethod]);

    let mut config = ProtocolConfig::Ssh(stored);
    forms.apply(&mut config, &policy);

    let ProtocolConfig::Ssh(saved) = config else {
        panic!("ssh config");
    };
    assert_eq!(saved.auth_method, Some(SshAuthMethod::Agent));
}

fn stored_ssh() -> SshSessionConfig {
    let ProtocolConfig::Ssh(config) = blank_config(ProtocolKind::Ssh) else {
        panic!("ssh config");
    };
    config
}

fn saved_ssh(
    forms: &ProtocolForms,
    stored: SshSessionConfig,
    policy: &FieldPolicy,
) -> SshSessionConfig {
    let mut config = ProtocolConfig::Ssh(stored);
    forms.apply(&mut config, policy);
    let ProtocolConfig::Ssh(saved) = config else {
        panic!("ssh config");
    };
    saved
}

#[test]
fn the_transfer_mode_and_delegation_are_saved_and_read_back() {
    let stored = stored_ssh();
    let mut forms = ProtocolForms::from_config(&ProtocolConfig::Ssh(stored.clone()));
    assert!(!forms.ssh.transfer_mode.is_set());
    assert!(!forms.ssh.delegate_credentials.is_set());

    for mode in [TransferMode::Scp, TransferMode::SftpWithScpFallback] {
        forms.edit(ProtocolEdit::Ssh(SshEdit::Transfer(mode)));
        forms.edit(ProtocolEdit::Ssh(SshEdit::Delegate(true)));
        let saved = saved_ssh(&forms, stored.clone(), &none());
        assert_eq!(saved.transfer_mode, Some(mode));
        assert!(saved.options.effective().delegate_credentials);

        let reopened = ProtocolForms::from_config(&ProtocolConfig::Ssh(saved));
        assert_eq!(reopened.ssh.transfer_mode, mode);
        assert_eq!(reopened.ssh.delegate_credentials.stored(), Some(true));
    }
    forms.edit(ProtocolEdit::Ssh(SshEdit::Delegate(false)));
    forms.edit(ProtocolEdit::Ssh(SshEdit::Transfer(TransferMode::Sftp)));
    let mut had_both = stored.clone();
    had_both.transfer_mode = Some(TransferMode::Scp);
    had_both.options.delegate_credentials = Some(true);
    let saved = saved_ssh(&forms, had_both, &none());
    assert_eq!(saved.transfer_mode, Some(TransferMode::Sftp));
    assert!(!saved.options.effective().delegate_credentials);
}

#[test]
fn the_new_ssh_fields_leave_the_other_options_alone() {
    let mut stored = stored_ssh();
    stored.options.agent_forwarding = Some(true);
    stored.options.smartcard_key = Some(
        transitus_core::model::SmartCardKeyChoice {
            token_label: Some("token".to_owned()),
            key_label: None,
            key_id: None,
            fingerprint: None,
        }
        .into(),
    );
    let mut forms = ProtocolForms::from_config(&ProtocolConfig::Ssh(stored.clone()));
    forms.edit(ProtocolEdit::Ssh(SshEdit::Delegate(true)));
    forms.edit(ProtocolEdit::Ssh(SshEdit::Transfer(TransferMode::Scp)));

    let saved = saved_ssh(&forms, stored.clone(), &none());

    assert!(saved.options.effective().agent_forwarding);
    assert_eq!(saved.options.smartcard_key, stored.options.smartcard_key);
    assert_eq!(saved.options.forwards, stored.options.forwards);
    assert_eq!(saved.auth_method, stored.auth_method);
}

fn card_key(label: &str) -> SmartCardKeyChoice {
    SmartCardKeyChoice {
        token_label: Some("work card".to_owned()),
        key_label: Some(label.to_owned()),
        key_id: None,
        fingerprint: Some(format!("SHA256:{label}")),
    }
}

#[test]
fn the_smart_card_key_is_saved_read_back_and_any_key_is_kept_as_the_sessions_own() {
    let stored = stored_ssh();
    let mut forms = ProtocolForms::from_config(&ProtocolConfig::Ssh(stored.clone()));
    assert!(!forms.ssh.smartcard_key.is_set());

    forms.edit(ProtocolEdit::Ssh(SshEdit::SmartCardKey(Some(card_key(
        "PIV AUTH",
    )))));
    let saved = saved_ssh(&forms, stored, &none());
    assert_eq!(
        saved.options.smartcard_key,
        Some(card_key("PIV AUTH").into())
    );
    let mut reopened = ProtocolForms::from_config(&ProtocolConfig::Ssh(saved.clone()));
    assert_eq!(reopened.ssh.smartcard_choice(), Some(&card_key("PIV AUTH")));

    // "Any key" over an inherited key is the session's own choice.
    reopened.edit(ProtocolEdit::Ssh(SshEdit::SmartCardKey(None)));
    let any = saved_ssh(&reopened, saved.clone(), &none());
    assert_eq!(any.options.smartcard_key, Some(SmartCardKey::Auto));
    let reopened = ProtocolForms::from_config(&ProtocolConfig::Ssh(any.clone()));
    assert!(reopened.ssh.smartcard_key == SmartCardKey::Auto);

    let mut reset = reopened;
    reset.edit(ProtocolEdit::Reset(FieldId::SshSmartCardKey));
    assert_eq!(saved_ssh(&reset, any, &none()).options.smartcard_key, None);
}

#[test]
fn a_stored_choice_that_restricts_nothing_reads_as_any_key() {
    let mut stored = stored_ssh();
    stored.options.smartcard_key = Some(SmartCardKeyChoice::default().into());
    let forms = ProtocolForms::from_config(&ProtocolConfig::Ssh(stored));
    assert!(forms.ssh.smartcard_key == SmartCardKey::Auto);
}

#[test]
fn a_typed_key_id_and_label_are_saved_read_back_and_drop_a_picked_fingerprint() {
    let stored = stored_ssh();
    let mut forms = ProtocolForms::from_config(&ProtocolConfig::Ssh(stored.clone()));
    forms.edit(ProtocolEdit::Ssh(SshEdit::SmartCardKey(Some(card_key(
        "PIV AUTH",
    )))));
    forms.edit(ProtocolEdit::Ssh(SshEdit::SmartCardKeyId("0A".to_owned())));
    forms.edit(ProtocolEdit::Ssh(SshEdit::SmartCardKeyLabel(
        "hidden".to_owned(),
    )));
    let typed = SmartCardKeyChoice {
        token_label: Some("work card".to_owned()),
        key_label: Some("hidden".to_owned()),
        key_id: Some("0A".to_owned()),
        fingerprint: None,
    };
    assert!(forms.validate(ProtocolKind::Ssh, &none()).is_empty());
    let saved = saved_ssh(&forms, stored.clone(), &none());
    assert_eq!(saved.options.smartcard_key, Some(typed.clone().into()));
    let mut reopened = ProtocolForms::from_config(&ProtocolConfig::Ssh(saved.clone()));
    assert_eq!(reopened.ssh.smartcard_choice(), Some(&typed));

    // Clearing the id and label leaves the token, which can be typed too.
    reopened.edit(ProtocolEdit::Ssh(SshEdit::SmartCardKeyId(" ".to_owned())));
    reopened.edit(ProtocolEdit::Ssh(SshEdit::SmartCardKeyLabel(String::new())));
    reopened.edit(ProtocolEdit::Ssh(SshEdit::SmartCardToken(
        "other card".to_owned(),
    )));
    let token_only = saved_ssh(&reopened, saved, &none());
    assert_eq!(
        token_only.options.smartcard_key,
        Some(
            SmartCardKeyChoice {
                token_label: Some("other card".to_owned()),
                ..SmartCardKeyChoice::default()
            }
            .into()
        )
    );
    let mut forms = ProtocolForms::from_config(&ProtocolConfig::Ssh(stored));
    forms.edit(ProtocolEdit::Ssh(SshEdit::SmartCardKeyLabel(
        "x".to_owned(),
    )));
    forms.edit(ProtocolEdit::Ssh(SshEdit::SmartCardKeyLabel(String::new())));
    assert!(forms.ssh.smartcard_key == SmartCardKey::Auto);
}

#[test]
fn a_key_id_that_is_not_hex_does_not_validate_unless_locked() {
    use transitus_core::model::SmartCardKeyIdError;
    let mut forms = ProtocolForms::from_config(&ProtocolConfig::Ssh(stored_ssh()));
    forms.edit(ProtocolEdit::Ssh(SshEdit::SmartCardKeyId("0g".to_owned())));
    assert_eq!(
        forms.validate(ProtocolKind::Ssh, &none()),
        [FormError::new(
            FieldId::SshSmartCardKey,
            ErrorKind::SmartCardKeyId(SmartCardKeyIdError::NotHex)
        )]
    );
    forms.edit(ProtocolEdit::Ssh(SshEdit::SmartCardKeyId("abc".to_owned())));
    assert_eq!(
        forms.validate(ProtocolKind::Ssh, &none())[0].kind,
        ErrorKind::SmartCardKeyId(SmartCardKeyIdError::OddLength)
    );
    let locked = FieldPolicy::locking([FieldId::SshSmartCardKey]);
    assert!(forms.validate(ProtocolKind::Ssh, &locked).is_empty());

    // A blank stored id reads as no id instead of an error the empty field cannot clear.
    let mut stored = stored_ssh();
    stored.options.smartcard_key = Some(
        SmartCardKeyChoice {
            key_id: Some(String::new()),
            ..SmartCardKeyChoice::default()
        }
        .into(),
    );
    let forms = ProtocolForms::from_config(&ProtocolConfig::Ssh(stored));
    assert!(forms.ssh.smartcard_key == SmartCardKey::Auto);
    assert_eq!(forms.ssh.smartcard_choice(), None);
}

#[test]
fn a_locked_smart_card_key_stays_as_stored() {
    let mut stored = stored_ssh();
    stored.options.smartcard_key = Some(card_key("PIV AUTH").into());
    let mut forms = ProtocolForms::from_config(&ProtocolConfig::Ssh(stored.clone()));
    forms.edit(ProtocolEdit::Ssh(SshEdit::SmartCardKey(None)));
    let policy = FieldPolicy::locking([FieldId::SshSmartCardKey]);

    let saved = saved_ssh(&forms, stored, &policy);

    assert_eq!(
        saved.options.smartcard_key,
        Some(card_key("PIV AUTH").into())
    );
}

#[test]
fn locked_transfer_and_delegation_fields_stay_as_stored() {
    let mut stored = stored_ssh();
    stored.transfer_mode = Some(TransferMode::Scp);
    let mut forms = ProtocolForms::from_config(&ProtocolConfig::Ssh(stored.clone()));
    forms.edit(ProtocolEdit::Ssh(SshEdit::Transfer(TransferMode::Sftp)));
    forms.edit(ProtocolEdit::Ssh(SshEdit::Delegate(true)));
    let policy = FieldPolicy::locking([FieldId::SshTransferMode, FieldId::SshDelegation]);

    let saved = saved_ssh(&forms, stored, &policy);

    assert_eq!(saved.transfer_mode, Some(TransferMode::Scp));
    assert!(!saved.options.effective().delegate_credentials);
}

#[test]
fn every_transfer_mode_has_its_own_label_and_explanation() {
    let modes = [
        TransferMode::Sftp,
        TransferMode::Scp,
        TransferMode::SftpWithScpFallback,
    ];
    let labels: std::collections::HashSet<_> = modes
        .iter()
        .map(|m| strings::transfer_mode_label(*m))
        .collect();
    let notes: std::collections::HashSet<_> = modes
        .iter()
        .map(|m| strings::transfer_mode_note(*m))
        .collect();

    assert_eq!((labels.len(), notes.len()), (3, 3));
}

/// The SSH tab offers Tab: the auth method, the profile, the custom algorithms switch, the
/// delegation check, the smart card key list, its button and the typed token, key id and key
/// label, the knock choice, the transfer mode, the transfers at once and the forwarding group
/// (add, agent, X11 mode), each section behind its header; a custom set adds the controls of its
/// four lists, the compression choice and the legacy check.
#[test]
fn tab_reaches_the_new_ssh_controls() {
    use crate::dialogs::keys::harness::Ui;

    let stops = |forms: &ProtocolForms| {
        let mut session = SessionForm::new_session(None, FieldPolicy::default());
        session
            .edit(Edit::Kind(ProtocolKind::Ssh))
            .expect("ssh is the default");
        let fields = FieldView::new(&session, &[]);
        Ui::new(ssh_view(
            &fields,
            &EditorContext::default(),
            &forms.ssh,
            &forms.transfer,
            true,
        ))
        .focusables()
        .len()
    };
    let mut forms = ProtocolForms::default();
    let headers = 6;
    assert_eq!(stops(&forms), headers + 1 + 5 + 2 + 1 + 3 + 3 + 1);

    forms.edit(ProtocolEdit::Ssh(SshEdit::Algorithms(
        AlgorithmsEdit::Custom {
            on: true,
            start: EditorContext::default().start_algorithms(None),
        },
    )));
    let lists = forms.ssh.algorithms.list_stops();
    assert_eq!(
        stops(&forms),
        headers + 1 + 5 + 2 + 1 + 3 + 3 + 1 + lists + 2
    );
}

#[test]
fn a_credential_makes_the_authentication_row_inactive_until_it_is_cleared() {
    use crate::dialogs::keys::harness::Ui;

    let forms = ProtocolForms::default();
    let view_of = |session: &SessionForm| {
        let fields = FieldView::new(session, &[]);
        let stops = Ui::new(ssh_view(
            &fields,
            &EditorContext::default(),
            &forms.ssh,
            &forms.transfer,
            true,
        ))
        .focusables()
        .len();
        (credential_decides_auth(&fields), stops)
    };
    let mut session = SessionForm::new_session(None, FieldPolicy::default());
    let (decides, open) = view_of(&session);
    assert!(!decides);

    session
        .edit(Edit::Credential(Some(
            transitus_core::model::CredentialRef::random(),
        )))
        .expect("credential");
    assert_eq!(
        view_of(&session),
        (true, open - 1),
        "the method list is gone"
    );

    session.edit(Edit::Credential(None)).expect("cleared");
    assert_eq!(view_of(&session), (false, open));
}

#[test]
fn a_bulk_edit_keeps_the_authentication_row_with_a_credential() {
    use super::super::bulk::BulkForm;
    use super::super::store::test_support::{folder, ssh_session};

    let lab = folder("Lab", None);
    let sessions = [
        ssh_session("a", lab.id, "10.0.0.1"),
        ssh_session("b", lab.id, "10.0.0.2"),
    ];
    let mut bulk = BulkForm::from_sessions(&sessions, FieldPolicy::default());
    bulk.edit(Edit::Credential(Some(
        transitus_core::model::CredentialRef::random(),
    )))
    .expect("credential");
    let fields = FieldView::new(bulk.scratch(), &[]).with_bulk(Some(&bulk));
    assert!(fields.form.general().credential.is_some());
    assert!(!credential_decides_auth(&fields));
}

fn stored_rdp() -> RdpSessionConfig {
    let ProtocolConfig::Rdp(config) = blank_config(ProtocolKind::Rdp) else {
        panic!("rdp config");
    };
    config
}

#[test]
fn a_new_rdp_session_requires_nla_and_the_opt_out_is_saved() {
    let stored = stored_rdp();
    assert_eq!(stored.settings().security, RdpSecurity::Nla);
    let mut forms = ProtocolForms::from_config(&ProtocolConfig::Rdp(stored.clone()));
    assert!(!forms.rdp.nla.is_set(), "NLA is inherited, not stored");
    forms.edit(ProtocolEdit::Rdp(RdpEdit::Nla(false)));
    forms.edit(ProtocolEdit::Rdp(RdpEdit::Scale("150 %".into())));
    forms.edit(ProtocolEdit::Connect(ConnectEdit::Attempts("1".into())));
    assert!(forms.validate(ProtocolKind::Rdp, &none()).is_empty());

    let mut config = ProtocolConfig::Rdp(stored);
    forms.apply(&mut config, &none());

    let ProtocolConfig::Rdp(saved) = config else {
        panic!("rdp config");
    };
    assert_eq!(saved.settings().security, RdpSecurity::TlsOnly);
    assert_eq!(saved.display.scale_percent, Some(RdpScale::Percent(150)));
    assert_eq!(saved.connect_attempts, Some(1));
    assert_eq!(
        ProtocolForms::from_config(&ProtocolConfig::Rdp(saved))
            .rdp
            .scale,
        "150"
    );
}

#[test]
fn the_action_bar_position_inherits_until_chosen_and_each_edge_round_trips() {
    let stored = stored_rdp();
    let forms = ProtocolForms::from_config(&ProtocolConfig::Rdp(stored.clone()));
    assert!(!forms.rdp.action_bar_position.is_set());
    for position in RdpBarPosition::ALL {
        let mut forms = ProtocolForms::from_config(&ProtocolConfig::Rdp(stored.clone()));
        forms.edit(ProtocolEdit::Rdp(RdpEdit::ActionBarPosition(position)));
        let mut config = ProtocolConfig::Rdp(stored.clone());
        forms.apply(&mut config, &none());
        let ProtocolConfig::Rdp(saved) = &config else {
            panic!("rdp config");
        };
        assert_eq!(saved.action_bar_position, Some(position));
        let reopened = ProtocolForms::from_config(&config);
        assert_eq!(reopened.rdp.action_bar_position.stored(), Some(position));

        forms.edit(ProtocolEdit::Reset(FieldId::RdpActionBarPosition));
        let mut reset = config.clone();
        forms.apply(&mut reset, &none());
        assert_eq!(reset, ProtocolConfig::Rdp(stored.clone()), "{position:?}");
    }
}
fn saved_rdp(forms: &ProtocolForms, stored: RdpSessionConfig) -> RdpSessionConfig {
    let mut config = ProtocolConfig::Rdp(stored);
    forms.apply(&mut config, &none());
    let ProtocolConfig::Rdp(saved) = config else {
        panic!("rdp config");
    };
    saved
}

fn gateway_edit(forms: &mut ProtocolForms, edit: RdpEdit) {
    forms.edit(ProtocolEdit::Rdp(edit));
}

#[test]
fn the_gateway_inherits_until_chosen_and_none_and_custom_round_trip_and_reset() {
    use transitus_core::model::{CredentialRef, GatewayCredential, RdpGateway, RdpGatewayChoice};

    let stored = stored_rdp();
    let mut forms = ProtocolForms::from_config(&ProtocolConfig::Rdp(stored.clone()));
    assert!(!forms.rdp.gateway.mode.is_set(), "inherited until chosen");
    assert_eq!(saved_rdp(&forms, stored.clone()).gateway, None);

    gateway_edit(&mut forms, RdpEdit::GatewayMode(GatewayMode::None));
    assert_eq!(
        saved_rdp(&forms, stored.clone()).gateway,
        Some(RdpGatewayChoice::None)
    );

    gateway_edit(&mut forms, RdpEdit::GatewayMode(GatewayMode::Custom));
    gateway_edit(&mut forms, RdpEdit::GatewayHost(" gw.example.com ".into()));
    gateway_edit(&mut forms, RdpEdit::GatewayPort("8443".into()));
    gateway_edit(&mut forms, RdpEdit::GatewaySignIn(GatewaySignIn::Ask));
    assert!(forms.validate(ProtocolKind::Rdp, &none()).is_empty());
    let saved = saved_rdp(&forms, stored.clone());
    assert_eq!(
        saved.gateway,
        Some(RdpGatewayChoice::Via(RdpGateway {
            host: "gw.example.com".into(),
            port: Some(8443),
            credential: GatewayCredential::Ask,
            usage: Default::default(),
            transport: Default::default(),
        }))
    );
    let reopened = ProtocolForms::from_config(&ProtocolConfig::Rdp(saved.clone()));
    assert!(reopened.rdp.gateway.is_custom());
    assert_eq!(
        (
            reopened.rdp.gateway.host.as_str(),
            reopened.rdp.gateway.port.as_str(),
            reopened.rdp.gateway.sign_in
        ),
        ("gw.example.com", "8443", GatewaySignIn::Ask)
    );

    let id = CredentialRef::random();
    gateway_edit(&mut forms, RdpEdit::GatewayPort(String::new()));
    gateway_edit(&mut forms, RdpEdit::GatewaySignIn(GatewaySignIn::Vault));
    gateway_edit(&mut forms, RdpEdit::GatewayVault(Some(id)));
    let vaulted = saved_rdp(&forms, stored.clone());
    let via = vaulted.gateway.as_ref().and_then(RdpGatewayChoice::via);
    let via = via.expect("a gateway");
    assert_eq!(
        (via.port, via.credential),
        (None, GatewayCredential::Use(id)),
        "an empty port is the default one"
    );

    forms.edit(ProtocolEdit::Reset(FieldId::RdpGateway));
    assert_eq!(saved_rdp(&forms, vaulted), stored, "back to inheriting");
}

#[test]
fn the_gateway_usage_is_written_when_not_the_default_and_reopens_as_saved() {
    use transitus_core::model::{RdpGatewayChoice, RdpGatewayUsage};

    let stored = stored_rdp();
    let mut forms = ProtocolForms::from_config(&ProtocolConfig::Rdp(stored.clone()));
    gateway_edit(&mut forms, RdpEdit::GatewayMode(GatewayMode::Custom));
    gateway_edit(&mut forms, RdpEdit::GatewayHost("gw.example.com".into()));
    let usage_of = |forms: &ProtocolForms| match saved_rdp(forms, stored.clone()).gateway {
        Some(RdpGatewayChoice::Via(gateway)) => gateway.usage,
        other => panic!("a gateway, found {other:?}"),
    };
    assert_eq!(usage_of(&forms), RdpGatewayUsage::Always);

    for usage in [
        RdpGatewayUsage::WhenDirectFails,
        RdpGatewayUsage::BypassLocal,
    ] {
        gateway_edit(&mut forms, RdpEdit::GatewayUsage(usage));
        assert_eq!(usage_of(&forms), usage);
        let reopened =
            ProtocolForms::from_config(&ProtocolConfig::Rdp(saved_rdp(&forms, stored.clone())));
        assert_eq!(reopened.rdp.gateway.usage, usage);
    }
}

#[test]
fn the_gateway_transport_is_written_only_for_rpc_over_http_and_reopens_as_saved() {
    use transitus_core::model::{RdpGatewayChoice, RdpGatewayTransport};

    let stored = stored_rdp();
    let mut forms = ProtocolForms::from_config(&ProtocolConfig::Rdp(stored.clone()));
    gateway_edit(&mut forms, RdpEdit::GatewayMode(GatewayMode::Custom));
    gateway_edit(&mut forms, RdpEdit::GatewayHost("gw.example.com".into()));
    let transport_of = |forms: &ProtocolForms| match saved_rdp(forms, stored.clone()).gateway {
        Some(RdpGatewayChoice::Via(gateway)) => gateway.transport,
        other => panic!("a gateway, found {other:?}"),
    };
    assert_eq!(transport_of(&forms), RdpGatewayTransport::Http);

    gateway_edit(
        &mut forms,
        RdpEdit::GatewayTransport(RdpGatewayTransport::RpcOverHttp),
    );
    assert_eq!(transport_of(&forms), RdpGatewayTransport::RpcOverHttp);
    let reopened =
        ProtocolForms::from_config(&ProtocolConfig::Rdp(saved_rdp(&forms, stored.clone())));
    assert_eq!(
        reopened.rdp.gateway.transport,
        RdpGatewayTransport::RpcOverHttp
    );
}

#[test]
fn rpc_over_http_refuses_the_sessions_smart_card_as_the_gateway_sign_in() {
    use transitus_core::model::RdpGatewayTransport;

    let stored = stored_rdp();
    let mut forms = ProtocolForms::from_config(&ProtocolConfig::Rdp(stored));
    let refused = |forms: &ProtocolForms| {
        forms
            .validate(ProtocolKind::Rdp, &none())
            .iter()
            .any(|error| {
                error.field == FieldId::RdpGatewaySignIn
                    && error.kind == ErrorKind::RdpGatewayRpchSmartCard
            })
    };
    gateway_edit(&mut forms, RdpEdit::GatewayMode(GatewayMode::Custom));
    gateway_edit(&mut forms, RdpEdit::GatewayHost("gw.example.com".into()));
    gateway_edit(
        &mut forms,
        RdpEdit::SmartCardReader(Some("Reader 0".into())),
    );
    gateway_edit(&mut forms, RdpEdit::SmartCardSignIn(true));
    assert!(!refused(&forms), "HTTP asks for the gateway account");

    gateway_edit(
        &mut forms,
        RdpEdit::GatewayTransport(RdpGatewayTransport::RpcOverHttp),
    );
    assert!(refused(&forms));

    gateway_edit(&mut forms, RdpEdit::GatewaySignIn(GatewaySignIn::Ask));
    assert!(!refused(&forms), "an asked gateway account serves");
    gateway_edit(
        &mut forms,
        RdpEdit::GatewaySignIn(GatewaySignIn::SameAsSession),
    );
    gateway_edit(&mut forms, RdpEdit::SmartCardSignIn(false));
    assert!(!refused(&forms), "the session's password serves");
}

#[test]
fn a_bad_gateway_blocks_saving_and_is_never_written() {
    let stored = stored_rdp();
    let mut forms = ProtocolForms::from_config(&ProtocolConfig::Rdp(stored.clone()));
    let problems = |forms: &ProtocolForms| -> Vec<(FieldId, ErrorKind)> {
        forms
            .validate(ProtocolKind::Rdp, &none())
            .into_iter()
            .map(|error| (error.field, error.kind))
            .collect()
    };
    gateway_edit(&mut forms, RdpEdit::GatewayMode(GatewayMode::Custom));
    assert_eq!(
        problems(&forms),
        [(FieldId::RdpGatewayHost, ErrorKind::RdpGatewayHostEmpty)]
    );

    gateway_edit(
        &mut forms,
        RdpEdit::GatewayHost("https://gw.example.com".into()),
    );
    assert_eq!(
        problems(&forms),
        [(FieldId::RdpGatewayHost, ErrorKind::RdpGatewayHostInvalid)]
    );

    gateway_edit(&mut forms, RdpEdit::GatewayHost("gw.example.com".into()));
    for port in ["0", "65536", "x"] {
        gateway_edit(&mut forms, RdpEdit::GatewayPort(port.into()));
        assert_eq!(
            problems(&forms),
            [(FieldId::RdpGatewayPort, ErrorKind::RdpGatewayPortInvalid)],
            "{port}"
        );
    }
    gateway_edit(&mut forms, RdpEdit::GatewayPort("443".into()));

    gateway_edit(&mut forms, RdpEdit::GatewaySignIn(GatewaySignIn::Vault));
    assert_eq!(
        problems(&forms),
        [(
            FieldId::RdpGatewayVault,
            ErrorKind::RdpGatewayCredentialMissing
        )]
    );
    assert_eq!(
        saved_rdp(&forms, stored.clone()),
        stored,
        "a draft that is wrong is not written"
    );

    gateway_edit(&mut forms, RdpEdit::GatewayMode(GatewayMode::None));
    assert_eq!(
        problems(&forms),
        [],
        "a draft that is not in use is not checked"
    );
}

#[test]
fn a_session_with_its_own_gateway_cannot_also_connect_through_a_hop() {
    use super::super::proxy_hop::JumpKind;

    let mut form = SessionForm::new_session(None, none());
    form.edit(Edit::Kind(ProtocolKind::Rdp)).expect("kind");
    let rdp = |edit| Edit::Protocol(ProtocolEdit::Rdp(edit));
    form.edit(rdp(RdpEdit::GatewayMode(GatewayMode::Custom)))
        .expect("mode");
    form.edit(rdp(RdpEdit::GatewayHost("gw.example.com".into())))
        .expect("host");
    let conflict = |form: &SessionForm| {
        form.validate(&EditorContext::default())
            .into_iter()
            .any(|error| error.kind == ErrorKind::RdpGatewayWithJump)
    };

    assert!(!conflict(&form), "inheriting the hop");
    for kind in [JumpKind::Session, JumpKind::Http, JumpKind::Socks] {
        form.edit(Edit::JumpKind(kind)).expect("hop");
        assert!(conflict(&form), "{kind:?}");
    }
    form.edit(Edit::JumpKind(JumpKind::Direct)).expect("direct");
    assert!(!conflict(&form), "connecting directly");

    form.edit(Edit::JumpKind(JumpKind::Http)).expect("hop");
    form.edit(rdp(RdpEdit::GatewayMode(GatewayMode::None)))
        .expect("none");
    assert!(!conflict(&form), "no gateway");
}

/// A unit is stored once the user sets it, also to the value it inherits, and only a reset
/// takes it back: an untouched save of a new session stores nothing.
#[test]
fn an_rdp_unit_is_stored_once_set_and_unset_by_a_reset() {
    let stored = stored_rdp();
    assert_eq!(
        stored.overrides(),
        transitus_core::model::RdpOverrides::default()
    );
    let saved = |forms: &ProtocolForms| {
        let mut config = ProtocolConfig::Rdp(stored.clone());
        forms.apply(&mut config, &none());
        let ProtocolConfig::Rdp(saved) = config else {
            panic!("rdp config");
        };
        saved
    };
    let mut forms = ProtocolForms::from_config(&ProtocolConfig::Rdp(stored.clone()));
    assert_eq!(saved(&forms), stored, "an untouched draft stores no unit");

    forms.edit(ProtocolEdit::Rdp(RdpEdit::Scale("125".into())));
    forms.edit(ProtocolEdit::Rdp(RdpEdit::Clipboard(ClipboardSharing::Off)));
    let changed = saved(&forms);
    assert_eq!(changed.display.scale_percent, Some(RdpScale::Percent(125)));
    assert_eq!(changed.channels.clipboard, Some(ClipboardSharing::Off));
    assert_eq!(
        (changed.security, changed.connect_attempts),
        (None, None),
        "units left alone stay unset"
    );

    // Set to what they inherit: still the session's own, an empty scale follows the screen.
    forms.edit(ProtocolEdit::Rdp(RdpEdit::Scale(String::new())));
    forms.edit(ProtocolEdit::Rdp(RdpEdit::Clipboard(
        ClipboardSharing::Both,
    )));
    let explicit = saved(&forms);
    assert_eq!(explicit.display.scale_percent, Some(RdpScale::FollowOs));
    assert_eq!(explicit.channels.clipboard, Some(ClipboardSharing::Both));

    forms.edit(ProtocolEdit::Reset(FieldId::RdpScale));
    forms.edit(ProtocolEdit::Reset(FieldId::RdpClipboard));
    assert_eq!(saved(&forms), stored, "reset: unset again");

    // A baseline value the session stores stays stored when the draft keeps it.
    let mut kept = stored.clone();
    kept.security = Some(RdpSecurity::Nla);
    kept.channels.clipboard = Some(ClipboardSharing::Both);
    let mut config = ProtocolConfig::Rdp(kept.clone());
    ProtocolForms::from_config(&config).apply(&mut config, &none());
    assert_eq!(config, ProtocolConfig::Rdp(kept));
}

#[test]
fn a_vnc_unit_is_stored_once_set_and_unset_by_a_reset() {
    let ProtocolConfig::Vnc(stored) = blank_config(ProtocolKind::Vnc) else {
        panic!("vnc config");
    };
    let saved = |forms: &ProtocolForms| {
        let mut config = ProtocolConfig::Vnc(stored.clone());
        forms.apply(&mut config, &none());
        let ProtocolConfig::Vnc(saved) = config else {
            panic!("vnc config");
        };
        saved
    };
    let mut forms = ProtocolForms::from_config(&ProtocolConfig::Vnc(stored.clone()));
    assert_eq!(saved(&forms), stored, "an untouched draft stores no unit");

    forms.edit(ProtocolEdit::Vnc(VncEdit::ViewOnly(true)));
    let changed = saved(&forms);
    assert_eq!(changed.display.view_only, Some(true));
    assert_eq!(
        changed.display.security, None,
        "units left alone stay unset"
    );

    forms.edit(ProtocolEdit::Vnc(VncEdit::ViewOnly(false)));
    assert_eq!(
        saved(&forms).display.view_only,
        Some(false),
        "off is the session's own choice"
    );

    forms.edit(ProtocolEdit::Reset(FieldId::VncViewOnly));
    assert_eq!(saved(&forms), stored, "reset: unset again");
}

#[test]
fn rdp_scale_is_validated_and_a_locked_nla_stays() {
    let mut forms = ProtocolForms::default();
    forms.edit(ProtocolEdit::Rdp(RdpEdit::Scale("99".into())));
    assert_eq!(
        forms.validate(ProtocolKind::Rdp, &none()),
        vec![FormError::new(
            FieldId::RdpScale,
            ErrorKind::RdpScaleInvalid
        )]
    );

    forms.edit(ProtocolEdit::Rdp(RdpEdit::Nla(false)));
    let mut config = ProtocolConfig::Rdp(stored_rdp());
    forms.apply(&mut config, &FieldPolicy::locking([FieldId::RdpNla]));
    let ProtocolConfig::Rdp(saved) = config else {
        panic!("rdp config");
    };
    assert_eq!(
        saved.settings().security,
        RdpSecurity::Nla,
        "locked by policy"
    );
    assert_eq!(
        saved.display.scale_percent, None,
        "an invalid scale is not written"
    );
}

fn form_of(kind: ProtocolKind) -> SessionForm {
    let mut form = SessionForm::new_session(None, FieldPolicy::default());
    form.edit(Edit::Kind(kind)).expect("a kind");
    form
}

#[test]
fn the_connect_rows_are_on_the_tab_of_every_protocol_that_dials_out_and_of_no_other() {
    use crate::dialogs::keys::harness::Ui;
    fn stops(element: Element<'_, Message>) -> usize {
        Ui::new(element).focusables().len()
    }

    for kind in ProtocolKind::ALL {
        let form = form_of(kind);
        let fields = FieldView::new(&form, &[]);
        let context = EditorContext::default();

        let with = stops(view(&fields, &form, &context));
        let without = stops(own_sections(&fields, &form, &context));

        let rows = if kind.is_network() { 2 } else { 0 };
        // The rows and the header of their Connection section.
        let section = usize::from(kind.is_network());
        assert_eq!(with - without, rows + section, "{kind:?}");
        let own = connect_attempts::rows(&fields, &form.protocols().connect, kind);
        assert_eq!(stops(own), rows, "{kind:?}");
    }
}

#[test]
fn the_transfer_limit_is_written_reset_and_kept_off_protocols_without_transfers() {
    for kind in ProtocolKind::ALL {
        let mut forms = ProtocolForms::from_config(&blank_config(kind));
        let mut config = blank_config(kind);
        forms.edit(ProtocolEdit::Transfer(TransferLimit::Unlimited));
        forms.apply(&mut config, &FieldPolicy::default());
        let stored = config
            .transfer_overrides()
            .map(|units| units.transfer_limit);
        if kind.has_transfers() {
            assert_eq!(stored, Some(Some(TransferLimit::Unlimited)), "{kind:?}");
        } else {
            assert_eq!(stored, None, "{kind:?}");
        }

        let reset = ProtocolEdit::reset(FieldId::TransferLimit).expect("a unit field");
        forms.edit(reset);
        forms.apply(&mut config, &FieldPolicy::default());
        let stored = config
            .transfer_overrides()
            .map(|units| units.transfer_limit);
        assert_eq!(stored.flatten(), None, "{kind:?}");

        let reloaded = ProtocolForms::from_config(&config);
        assert_eq!(reloaded.transfer.limit.get(), None, "{kind:?}");
    }

    let mut config = blank_config(ProtocolKind::Ftp);
    let ProtocolConfig::Ftp(ftp) = &mut config else {
        panic!("ftp");
    };
    ftp.transfer_limit = TransferLimit::limited(12);
    let forms = ProtocolForms::from_config(&config);
    assert_eq!(
        forms.transfer.limit.get(),
        TransferLimit::limited(12).as_ref()
    );
}

#[test]
fn the_transfer_limit_row_is_one_tab_stop() {
    use crate::dialogs::keys::harness::Ui;

    for kind in ProtocolKind::ALL {
        let form = form_of(kind);
        let fields = FieldView::new(&form, &[]);
        let row = Ui::new(transfer_limit::row(&fields, &form.protocols().transfer))
            .focusables()
            .len();
        assert_eq!(row, 1, "{kind:?}");
    }
}

#[test]
fn typing_in_a_connect_row_edits_its_unit() {
    use crate::dialogs::keys::harness::Ui;

    let form = form_of(ProtocolKind::Rdp);
    let fields = FieldView::new(&form, &[]);
    let mut ui = Ui::new(connect_attempts::rows(
        &fields,
        &form.protocols().connect,
        ProtocolKind::Rdp,
    ));

    ui.tab();
    let timeout = ui.type_text("5");
    ui.tab();
    let attempts = ui.type_text("3");

    let connect = |messages: Vec<Message>| match messages.into_iter().last() {
        Some(Message::Edit(Edit::Protocol(ProtocolEdit::Connect(edit)))) => edit,
        other => panic!("not a connect edit: {other:?}"),
    };
    // The boxes start with the inherited values, 30 and 5.
    assert_eq!(connect(timeout), ConnectEdit::Timeout("305".to_owned()));
    assert_eq!(connect(attempts), ConnectEdit::Attempts("53".to_owned()));
}

#[test]
fn out_of_range_connect_input_is_refused_and_never_written_for_every_protocol() {
    let timeouts = [("0", false), ("1", true), (" 300 ", true), ("301", false)]
        .into_iter()
        .chain([("-1", false), ("abc", false), ("", false), ("70000", false)]);
    let attempts = [("0", false), ("1", true), ("20", true), ("21", false)]
        .into_iter()
        .chain([("256", false), ("x", false), ("", false), ("1.5", false)]);
    for kind in ProtocolKind::ALL
        .into_iter()
        .filter(|kind| kind.is_network())
    {
        let blank = blank_config(kind);
        for (text, valid) in timeouts.clone() {
            let mut forms = ProtocolForms::from_config(&blank);
            forms.edit(ProtocolEdit::Connect(ConnectEdit::Timeout(text.into())));
            let errors = forms.validate(kind, &none());
            let wanted = (!valid)
                .then(|| FormError::new(FieldId::ConnectTimeout, ErrorKind::ConnectTimeoutInvalid));
            assert_eq!(
                errors,
                wanted.into_iter().collect::<Vec<_>>(),
                "{kind:?} {text:?}"
            );
            let mut config = blank.clone();
            forms.apply(&mut config, &none());
            let stored = config.connect_overrides().expect("dials out").timeout_secs;
            assert_eq!(stored.is_some(), valid, "{kind:?} {text:?}");
        }
        for (text, valid) in attempts.clone() {
            let mut forms = ProtocolForms::from_config(&blank);
            forms.edit(ProtocolEdit::Connect(ConnectEdit::Attempts(text.into())));
            let errors = forms.validate(kind, &none());
            let wanted = (!valid).then(|| {
                FormError::new(FieldId::ConnectAttempts, ErrorKind::ConnectAttemptsInvalid)
            });
            assert_eq!(
                errors,
                wanted.into_iter().collect::<Vec<_>>(),
                "{kind:?} {text:?}"
            );
            let mut config = blank.clone();
            forms.apply(&mut config, &none());
            let stored = config.connect_overrides().expect("dials out").attempts;
            assert_eq!(stored.is_some(), valid, "{kind:?} {text:?}");
        }
    }
    for kind in [ProtocolKind::Serial, ProtocolKind::LocalShell] {
        let mut forms = ProtocolForms::default();
        forms.edit(ProtocolEdit::Connect(ConnectEdit::Timeout("0".into())));
        let connect_errors = forms
            .validate(kind, &none())
            .into_iter()
            .filter(|error| {
                matches!(
                    error.field,
                    FieldId::ConnectTimeout | FieldId::ConnectAttempts
                )
            })
            .count();
        assert_eq!(connect_errors, 0, "{kind:?}");
        let blank = blank_config(kind);
        assert_eq!(saved(&forms, blank.clone()), blank, "{kind:?}");
    }
}

/// A policy forbidding TLS only locks the choice to NLA; a session stored without NLA opens
/// as stored (not rewritten on open) and is saved with NLA.
#[test]
fn forbidding_tls_only_locks_the_choice_and_saving_a_stored_tls_only_session_sets_nla() {
    let locked = transitus_core::settings::LockedFields {
        rdp_allow_tls_only: true,
        ..Default::default()
    };
    let policy = FieldPolicy::from_settings(
        &locked,
        transitus_term::session_log::SessionLogPolicy::unrestricted(),
    );
    assert!(!policy.allows(FieldId::RdpNla));
    assert!(policy.allows(FieldId::RdpScale), "only the NLA choice");

    let mut stored = stored_rdp();
    stored.security = Some(RdpSecurity::TlsOnly);
    let mut forms = ProtocolForms::from_config(&ProtocolConfig::Rdp(stored.clone()));
    assert_eq!(
        forms.rdp.nla.stored(),
        Some(false),
        "opens as stored, not rewritten"
    );

    let mut config = ProtocolConfig::Rdp(stored);
    forms.apply(&mut config, &policy);
    let ProtocolConfig::Rdp(saved) = &config else {
        panic!("rdp config");
    };
    assert_eq!(saved.settings().security, RdpSecurity::Nla);

    forms.edit(ProtocolEdit::Rdp(RdpEdit::Nla(false)));
    let mut blank = ProtocolConfig::Rdp(stored_rdp());
    forms.apply(&mut blank, &policy);
    let ProtocolConfig::Rdp(saved) = blank else {
        panic!("rdp config");
    };
    assert_eq!(
        saved.settings().security,
        RdpSecurity::Nla,
        "never TLS only"
    );
}

fn saved_channels(forms: &ProtocolForms, policy: &FieldPolicy) -> RdpChannelSettings {
    let mut config = ProtocolConfig::Rdp(stored_rdp());
    forms.apply(&mut config, policy);
    let ProtocolConfig::Rdp(saved) = config else {
        panic!("rdp config");
    };
    saved.settings().channels()
}

#[test]
fn the_webauthn_row_writes_on_and_reset_writes_none() {
    let mut forms = ProtocolForms::from_config(&ProtocolConfig::Rdp(stored_rdp()));
    assert!(!forms.rdp.webauthn.is_set());
    assert_eq!(saved_rdp(&forms, stored_rdp()).channels.webauthn, None);

    forms.edit(ProtocolEdit::Rdp(RdpEdit::WebAuthn(true)));
    let saved = saved_rdp(&forms, stored_rdp());
    assert_eq!(saved.channels.webauthn, Some(true));
    assert!(saved.settings().webauthn);

    let mut reopened = ProtocolForms::from_config(&ProtocolConfig::Rdp(saved.clone()));
    assert_eq!(reopened.rdp.webauthn.stored(), Some(true));
    reopened.edit(ProtocolEdit::Reset(FieldId::RdpWebAuthn));
    assert_eq!(saved_rdp(&reopened, saved).channels.webauthn, None);
}

#[test]
fn a_locked_webauthn_row_keeps_the_stored_value() {
    let mut stored = stored_rdp();
    stored.channels.webauthn = Some(true);
    let policy = FieldPolicy::locking([FieldId::RdpWebAuthn]);
    let mut forms = ProtocolForms::from_config(&ProtocolConfig::Rdp(stored.clone()));
    forms.edit(ProtocolEdit::Rdp(RdpEdit::WebAuthn(false)));

    let mut config = ProtocolConfig::Rdp(stored.clone());
    forms.apply(&mut config, &policy);

    assert_eq!(config, ProtocolConfig::Rdp(stored.clone()));
    forms.edit(ProtocolEdit::Reset(FieldId::RdpWebAuthn));
    let mut config = ProtocolConfig::Rdp(stored.clone());
    forms.apply(&mut config, &policy);
    assert_eq!(
        config,
        ProtocolConfig::Rdp(stored),
        "a reset does not unlock it"
    );
}

#[test]
fn the_prompt_row_defaults_on_and_writes_off_and_reset_writes_none() {
    let mut forms = ProtocolForms::from_config(&ProtocolConfig::Rdp(stored_rdp()));
    assert!(!forms.rdp.webauthn_prompt.is_set());
    let saved = saved_rdp(&forms, stored_rdp());
    assert_eq!(saved.channels.webauthn_prompt, None);
    assert!(saved.settings().webauthn_prompt, "built in: ask");

    forms.edit(ProtocolEdit::Rdp(RdpEdit::WebAuthnPrompt(false)));
    let saved = saved_rdp(&forms, stored_rdp());
    assert_eq!(saved.channels.webauthn_prompt, Some(false));
    assert!(!saved.settings().webauthn_prompt);

    forms.edit(ProtocolEdit::Reset(FieldId::RdpWebAuthnPrompt));
    assert_eq!(saved_rdp(&forms, saved).channels.webauthn_prompt, None);
}

#[test]
fn a_locked_prompt_row_keeps_the_stored_value() {
    let mut stored = stored_rdp();
    stored.channels.webauthn_prompt = Some(false);
    let policy = FieldPolicy::locking([FieldId::RdpWebAuthnPrompt]);
    let mut forms = ProtocolForms::from_config(&ProtocolConfig::Rdp(stored.clone()));
    forms.edit(ProtocolEdit::Rdp(RdpEdit::WebAuthnPrompt(true)));

    let mut config = ProtocolConfig::Rdp(stored.clone());
    forms.apply(&mut config, &policy);

    assert_eq!(config, ProtocolConfig::Rdp(stored));
}

/// A new folder is only saved once its warning was accepted; editing the folder again
/// needs a new acceptance; a stored folder does not ask again.
#[test]
fn a_shared_folder_needs_a_full_path_and_the_warning_accepted() {
    let folder = std::env::temp_dir().join("transitus-share");
    let mut forms = ProtocolForms::default();
    assert!(!forms.rdp.clipboard.is_set());
    assert!(!forms.vnc.clipboard.is_set());
    assert_eq!(
        saved_channels(&forms, &none()),
        RdpChannelSettings::default()
    );

    forms.edit(ProtocolEdit::Rdp(RdpEdit::Clipboard(
        ClipboardSharing::ToRemote,
    )));
    forms.edit(ProtocolEdit::Rdp(RdpEdit::DriveFolder(
        "relative/dir".into(),
    )));
    let drive_error = |problem| FormError::new(FieldId::RdpDrive, ErrorKind::RdpDrive(problem));
    assert_eq!(
        forms.validate(ProtocolKind::Rdp, &none()),
        vec![drive_error(DriveProblem::NotAbsolute)]
    );
    let disk = folder
        .ancestors()
        .last()
        .expect("root")
        .display()
        .to_string();
    forms.edit(ProtocolEdit::Rdp(RdpEdit::DriveFolder(disk)));
    assert_eq!(
        forms.validate(ProtocolKind::Rdp, &none()),
        vec![drive_error(DriveProblem::WholeDisk)]
    );

    forms.edit(ProtocolEdit::Rdp(RdpEdit::DriveFolder(
        folder.display().to_string(),
    )));
    assert!(forms.rdp.drive.needs_acceptance());
    assert_eq!(
        forms.validate(ProtocolKind::Rdp, &none()),
        vec![drive_error(DriveProblem::NotAccepted)]
    );
    assert_eq!(
        saved_channels(&forms, &none()).drive,
        None,
        "not before accepting"
    );

    forms.edit(ProtocolEdit::Rdp(RdpEdit::DriveAccepted(true)));
    assert!(forms.validate(ProtocolKind::Rdp, &none()).is_empty());
    let saved = saved_channels(&forms, &none());
    assert_eq!(saved.clipboard, ClipboardSharing::ToRemote);
    assert_eq!(saved.drive, Some(RdpDriveShare::new(folder.clone())));

    // Reopened: the stored folder is accepted already; another one asks again.
    let mut stored = stored_rdp();
    stored.channels = saved.into();
    let mut reopened = ProtocolForms::from_config(&ProtocolConfig::Rdp(stored));
    assert!(!reopened.rdp.drive.needs_acceptance());
    assert!(reopened.validate(ProtocolKind::Rdp, &none()).is_empty());
    reopened.edit(ProtocolEdit::Rdp(RdpEdit::DriveFolder(
        folder.join("other").display().to_string(),
    )));
    assert!(!reopened.validate(ProtocolKind::Rdp, &none()).is_empty());
    reopened.edit(ProtocolEdit::Rdp(RdpEdit::DriveFolder(String::new())));
    assert_eq!(saved_channels(&reopened, &none()).drive, None, "cleared");
}

/// An admin policy that turns a channel off locks its field: nothing typed is saved
/// and it is not validated.
#[test]
fn the_admin_policy_locks_the_channel_fields() {
    let locked = transitus_core::settings::LockedFields {
        rdp_clipboard: true,
        rdp_drive_redirection: true,
        ..Default::default()
    };
    let policy = FieldPolicy::from_settings(
        &locked,
        transitus_term::session_log::SessionLogPolicy::unrestricted(),
    );
    assert!(!policy.allows(FieldId::RdpClipboard) && !policy.allows(FieldId::RdpDrive));

    let mut forms = ProtocolForms::default();
    forms.edit(ProtocolEdit::Rdp(RdpEdit::Clipboard(
        ClipboardSharing::ToRemote,
    )));
    forms.edit(ProtocolEdit::Rdp(RdpEdit::DriveFolder("relative".into())));
    assert!(forms.validate(ProtocolKind::Rdp, &policy).is_empty());
    assert_eq!(
        saved_channels(&forms, &policy),
        RdpChannelSettings::default()
    );
}

fn share_edits(folder: &std::path::Path) -> [ProtocolEdit; 2] {
    [
        ProtocolEdit::Rdp(RdpEdit::DriveFolder(folder.display().to_string())),
        ProtocolEdit::Rdp(RdpEdit::DriveAccepted(true)),
    ]
}

/// A read-only share is saved with its flag and reopens read-only; making it writable
/// asks for the warning again, making it read-only does not.
#[test]
fn the_read_only_choice_of_a_shared_folder_round_trips() {
    let folder = std::env::temp_dir().join("transitus-share");
    let mut forms = ProtocolForms::default();
    for edit in share_edits(&folder) {
        forms.edit(edit);
    }
    assert!(!forms.rdp.drive.read_only, "writable unless asked");
    assert_eq!(
        saved_channels(&forms, &none()).drive,
        Some(RdpDriveShare::new(folder.clone()))
    );

    forms.edit(ProtocolEdit::Rdp(RdpEdit::DriveReadOnly(true)));
    assert!(forms.validate(ProtocolKind::Rdp, &none()).is_empty());
    let saved = saved_channels(&forms, &none());
    let read_only = RdpDriveShare {
        read_only: true,
        ..RdpDriveShare::new(folder.clone())
    };
    assert_eq!(saved.drive, Some(read_only.clone()));

    let mut stored = stored_rdp();
    stored.channels = saved.into();
    let mut reopened = ProtocolForms::from_config(&ProtocolConfig::Rdp(stored));
    assert!(reopened.rdp.drive.read_only);
    assert!(!reopened.rdp.drive.needs_acceptance());
    assert_eq!(
        saved_channels(&reopened, &none()).drive,
        Some(read_only.clone()),
        "an untouched share keeps its flag"
    );

    reopened.edit(ProtocolEdit::Rdp(RdpEdit::DriveReadOnly(false)));
    assert!(reopened.rdp.drive.needs_acceptance());
    assert_eq!(
        reopened.validate(ProtocolKind::Rdp, &none()),
        vec![FormError::new(
            FieldId::RdpDrive,
            ErrorKind::RdpDrive(DriveProblem::NotAccepted)
        )]
    );
    reopened.edit(ProtocolEdit::Rdp(RdpEdit::DriveAccepted(true)));
    assert_eq!(
        saved_channels(&reopened, &none()).drive,
        Some(RdpDriveShare::new(folder)),
    );
    reopened.edit(ProtocolEdit::Rdp(RdpEdit::DriveReadOnly(true)));
    assert!(!reopened.rdp.drive.needs_acceptance());
}

/// The drive lock covers the read-only choice: it is not validated or written, and the
/// stored flag stays.
#[test]
fn a_locked_drive_keeps_its_stored_read_only_choice() {
    let policy = FieldPolicy::locking([FieldId::RdpDrive]);
    assert!(!policy.allows(FieldId::RdpDriveReadOnly));
    assert!(FieldPolicy::locking([FieldId::RdpClipboard]).allows(FieldId::RdpDriveReadOnly));

    let folder = std::env::temp_dir().join("transitus-share");
    let stored_share = RdpDriveShare {
        read_only: true,
        ..RdpDriveShare::new(folder)
    };
    let mut stored = stored_rdp();
    stored.channels.drive = Some(RdpShare::On(stored_share.clone()));
    let mut forms = ProtocolForms::from_config(&ProtocolConfig::Rdp(stored.clone()));
    forms.edit(ProtocolEdit::Rdp(RdpEdit::DriveReadOnly(false)));
    assert!(forms.validate(ProtocolKind::Rdp, &policy).is_empty());
    let mut config = ProtocolConfig::Rdp(stored);
    forms.apply(&mut config, &policy);
    let ProtocolConfig::Rdp(saved) = config else {
        panic!("rdp config");
    };
    assert_eq!(saved.channels.drive, Some(RdpShare::On(stored_share)));
}

fn monitor_choice(left_out: &[&str]) -> RdpMonitorChoice {
    RdpMonitorChoice {
        on_monitors: true,
        left_out: left_out.iter().map(|name| (*name).to_owned()).collect(),
        span: true,
    }
}

fn saved_monitors(forms: &ProtocolForms) -> RdpMonitorChoice {
    let mut config = ProtocolConfig::Rdp(stored_rdp());
    forms.apply(&mut config, &none());
    let ProtocolConfig::Rdp(saved) = config else {
        panic!("rdp config");
    };
    saved.settings().monitors
}

/// The monitor choice is saved by name with the monitors left out, and reopens as saved,
/// also with a monitor that is not connected now.
#[test]
fn the_monitor_choice_round_trips_and_keeps_monitors_that_are_not_connected() {
    let mut forms = ProtocolForms::default();
    assert_eq!(saved_monitors(&forms), RdpMonitorChoice::default());
    for change in [
        monitor_picker::Message::OnMonitors(true),
        monitor_picker::Message::Select("DP-2".into(), false),
        monitor_picker::Message::Select("gone".into(), false),
        monitor_picker::Message::Span(true),
    ] {
        forms.edit(ProtocolEdit::Rdp(RdpEdit::Monitors(change)));
    }
    let wanted = monitor_choice(&["DP-2", "gone"]);
    assert_eq!(saved_monitors(&forms), wanted);

    let mut stored = stored_rdp();
    stored.display.monitors = Some(wanted.clone());
    let mut reopened = ProtocolForms::from_config(&ProtocolConfig::Rdp(stored));
    assert_eq!(reopened.rdp.monitors, wanted);
    assert_eq!(saved_monitors(&reopened), wanted);
    reopened.edit(ProtocolEdit::Rdp(RdpEdit::Monitors(
        monitor_picker::Message::Select("gone".into(), true),
    )));
    assert_eq!(saved_monitors(&reopened), monitor_choice(&["DP-2"]));
}

/// The choice is checked against the limits of the model: nothing invalid is saved.
#[test]
fn a_monitor_choice_beyond_the_model_limits_is_refused() {
    let mut forms = ProtocolForms::default();
    for number in 0..33 {
        forms.edit(ProtocolEdit::Rdp(RdpEdit::Monitors(
            monitor_picker::Message::Select(format!("DP-{number}"), false),
        )));
    }
    let error = |kind| FormError::new(FieldId::RdpMonitors, ErrorKind::RdpMonitors(kind));
    assert_eq!(
        forms.validate(ProtocolKind::Rdp, &none()),
        vec![error(
            transitus_core::model::RdpMonitorChoiceError::TooManyMonitors
        )]
    );
    assert_eq!(saved_monitors(&forms), RdpMonitorChoice::default());

    for (name, kind) in [
        (
            "x".repeat(129),
            transitus_core::model::RdpMonitorChoiceError::NameTooLong,
        ),
        (
            "DP\u{7}1".to_owned(),
            transitus_core::model::RdpMonitorChoiceError::NameControl,
        ),
    ] {
        let mut stored = stored_rdp();
        stored
            .display
            .monitors
            .get_or_insert_default()
            .left_out
            .insert(name);
        let forms = ProtocolForms::from_config(&ProtocolConfig::Rdp(stored));
        assert_eq!(
            forms.validate(ProtocolKind::Rdp, &none()),
            vec![error(kind)]
        );
    }
}

/// The saved reader stays in the pick list when it is not attached, after a refresh too.
#[test]
fn the_saved_reader_stays_selectable_when_it_is_not_attached() {
    let labels = |readers: &[&str], current: Option<&str>| -> Vec<String> {
        let readers: Vec<String> = readers.iter().map(|r| (*r).to_owned()).collect();
        smartcard_choices(&readers, current)
            .into_iter()
            .map(|choice| choice.label)
            .collect()
    };
    assert_eq!(
        labels(&["A", "B"], Some("A")),
        [strings::EDITOR_RDP_SMARTCARD_NONE, "A", "B"]
    );
    assert_eq!(
        labels(&["B"], Some("A")),
        [
            strings::EDITOR_RDP_SMARTCARD_NONE,
            "B",
            &strings::editor_rdp_smartcard_missing("A")
        ]
    );
}

/// The picked reader is saved and read back; an admin policy that turns smart card
/// redirection off locks the field so a picked reader is not saved.
#[test]
fn the_smartcard_reader_is_saved_unless_the_admin_policy_locks_it() {
    let reader = "Yubico YubiKey CCID 0".to_owned();
    let mut forms = ProtocolForms::default();
    assert_eq!(saved_channels(&forms, &none()).smartcard, None);
    forms.edit(ProtocolEdit::Rdp(RdpEdit::SmartCardReader(Some(
        reader.clone(),
    ))));
    let saved = saved_channels(&forms, &none());
    assert_eq!(
        saved.smartcard,
        Some(RdpSmartCardShare {
            reader: reader.clone(),
            sign_in_without_nla: false,
        })
    );
    let mut stored = stored_rdp();
    stored.channels = saved.into();
    let reopened = ProtocolForms::from_config(&ProtocolConfig::Rdp(stored));
    assert_eq!(reopened.rdp.smartcard, Some(reader.clone()));

    let locked = transitus_core::settings::LockedFields {
        rdp_smartcard_redirection: true,
        ..Default::default()
    };
    let policy = FieldPolicy::from_settings(
        &locked,
        transitus_term::session_log::SessionLogPolicy::unrestricted(),
    );
    assert!(!policy.allows(FieldId::RdpSmartCard) && policy.allows(FieldId::RdpDrive));
    assert_eq!(saved_channels(&forms, &policy).smartcard, None);
}

/// Smart card sign-in is saved with the reader, off by default, reopens as saved,
/// leaves the session's own NLA choice alone, and a policy that forbids it keeps what is
/// stored.
#[test]
fn smart_card_sign_in_is_saved_with_the_reader_unless_the_admin_policy_locks_it() {
    let reader = "Yubico YubiKey CCID 0".to_owned();
    let mut forms = ProtocolForms::default();
    forms.edit(ProtocolEdit::Rdp(RdpEdit::SmartCardReader(Some(
        reader.clone(),
    ))));
    let share = |channels: RdpChannelSettings| channels.smartcard.expect("the reader");
    assert!(!share(saved_channels(&forms, &none())).sign_in_without_nla);

    forms.edit(ProtocolEdit::Rdp(RdpEdit::SmartCardSignIn(true)));
    let saved = saved_channels(&forms, &none());
    assert!(share(saved.clone()).sign_in_without_nla);
    let mut stored = stored_rdp();
    stored.channels = saved.into();
    let ProtocolConfig::Rdp(applied) = ({
        let mut config = ProtocolConfig::Rdp(stored.clone());
        forms.apply(&mut config, &none());
        config
    }) else {
        panic!("rdp config");
    };
    assert_eq!(
        applied.settings().security,
        RdpSecurity::Nla,
        "the NLA choice is its own"
    );
    let reopened = ProtocolForms::from_config(&ProtocolConfig::Rdp(stored));
    assert!(reopened.rdp.smartcard_sign_in);

    // No reader, no sign-in.
    forms.edit(ProtocolEdit::Rdp(RdpEdit::SmartCardReader(None)));
    assert_eq!(saved_channels(&forms, &none()).smartcard, None);
    forms.edit(ProtocolEdit::Rdp(RdpEdit::SmartCardReader(Some(
        reader.clone(),
    ))));

    let locked = transitus_core::settings::LockedFields {
        rdp_smartcard_nla_fallback: true,
        ..Default::default()
    };
    let policy = FieldPolicy::from_settings(
        &locked,
        transitus_term::session_log::SessionLogPolicy::unrestricted(),
    );
    assert!(!policy.allows(FieldId::RdpSmartCardSignIn));
    assert!(
        policy.allows(FieldId::RdpSmartCard),
        "the reader stays editable"
    );
    assert!(
        !share(saved_channels(&forms, &policy)).sign_in_without_nla,
        "the locked choice stays as stored (off)"
    );
}

/// The picker offers none, the attached readers, and a stored reader that is gone.
#[test]
fn the_reader_picker_offers_attached_readers_and_keeps_a_missing_stored_one() {
    let readers = vec!["A 0".to_owned(), "B 1".to_owned()];
    let values = |current: Option<&str>| {
        smartcard_choices(&readers, current)
            .into_iter()
            .map(|choice| choice.value)
            .collect::<Vec<_>>()
    };
    let attached = vec![None, Some("A 0".to_owned()), Some("B 1".to_owned())];
    assert_eq!(values(None), attached);
    assert_eq!(values(Some("B 1")), attached);
    let choices = smartcard_choices(&readers, Some("Gone 2"));
    assert_eq!(choices.len(), 4);
    assert_eq!(choices[3].value.as_deref(), Some("Gone 2"));
    assert_eq!(
        choices[3].label,
        strings::editor_rdp_smartcard_missing("Gone 2")
    );
}

#[test]
fn serial_needs_a_device_and_a_positive_baud_rate() {
    let mut forms = ProtocolForms::default();
    assert_eq!(
        forms.validate(ProtocolKind::Serial, &none()),
        vec![FormError::new(
            FieldId::SerialDevice,
            ErrorKind::DeviceInvalid
        )]
    );

    forms.edit(ProtocolEdit::Serial(SerialEdit::Device("COM3".to_owned())));
    assert!(forms.validate(ProtocolKind::Serial, &none()).is_empty());

    for bad in ["0", "abc", "-9600", ""] {
        forms.edit(ProtocolEdit::Serial(SerialEdit::BaudRate(bad.to_owned())));
        assert_eq!(
            forms.validate(ProtocolKind::Serial, &none()),
            vec![FormError::new(
                FieldId::SerialBaudRate,
                ErrorKind::BaudRateInvalid
            )],
            "baud rate `{bad}`"
        );
    }
}

#[test]
fn a_telnet_terminal_type_is_a_short_word_without_spaces() {
    let mut forms = ProtocolForms::default();
    for good in ["xterm", "vt100", "xterm-256color"] {
        forms.edit(ProtocolEdit::Telnet(TelnetEdit::TerminalType(
            good.to_owned(),
        )));
        assert!(forms.validate(ProtocolKind::Telnet, &none()).is_empty());
    }
    for bad in ["", "   ", "two words", "tab\tbed", &"x".repeat(41)] {
        forms.edit(ProtocolEdit::Telnet(TelnetEdit::TerminalType(
            bad.to_owned(),
        )));
        assert_eq!(forms.validate(ProtocolKind::Telnet, &none()).len(), 1);
    }
}

#[test]
fn a_locked_field_is_not_validated() {
    let mut forms = ProtocolForms::default();
    forms.edit(ProtocolEdit::Telnet(
        TelnetEdit::TerminalType(String::new()),
    ));
    let policy = FieldPolicy::locking([FieldId::TelnetTerminalType]);

    assert!(forms.validate(ProtocolKind::Telnet, &policy).is_empty());
}

#[test]
fn choosing_ultravnc_ms_logon_ii_connects_with_only_that_security_type() {
    use transitus_rfb::security::MS_LOGON_II_ID;

    assert_eq!(
        strings::vnc_security_label(VncSecurityPreference::MsLogonIi),
        "UltraVNC MS-Logon II"
    );
    let mut forms = ProtocolForms::from_config(&blank_config(ProtocolKind::Vnc));
    forms.edit(ProtocolEdit::Vnc(VncEdit::Security(
        VncSecurityPreference::MsLogonIi,
    )));
    let mut config = blank_config(ProtocolKind::Vnc);
    forms.apply(&mut config, &FieldPolicy::default());

    let ProtocolConfig::Vnc(saved) = config else {
        panic!("vnc config");
    };
    let settings = saved.display_settings();
    assert_eq!(settings.security, VncSecurityPreference::MsLogonIi);
    let registry = crate::vnc::connect::SecurityChoice(&settings).registry();
    assert!(registry.contains(MS_LOGON_II_ID));
    assert_eq!((0..=u8::MAX).filter(|id| registry.contains(*id)).count(), 1);
}

#[test]
fn the_vnc_tab_writes_its_settings_and_leaves_locked_and_general_fields_alone() {
    let ProtocolConfig::Vnc(mut stored) = blank_config(ProtocolKind::Vnc) else {
        panic!("vnc config");
    };
    stored.host = "kvm".to_owned();
    let mut forms = ProtocolForms::from_config(&ProtocolConfig::Vnc(stored.clone()));
    assert_eq!(
        forms.vnc,
        VncForm::default(),
        "a new session is deny-by-default"
    );
    for edit in [
        VncEdit::Security(VncSecurityPreference::VeNCrypt),
        VncEdit::Username("  ops\u{7}  ".to_owned()),
        VncEdit::ViewOnly(true),
        VncEdit::Scale(VncScaleMode::Actual),
        VncEdit::Clipboard(VncClipboard::Both),
        VncEdit::Plaintext(true),
    ] {
        forms.edit(ProtocolEdit::Vnc(edit));
    }
    let policy = FieldPolicy::locking([FieldId::VncPlaintext]);

    let mut config = ProtocolConfig::Vnc(stored.clone());
    forms.apply(&mut config, &policy);

    let ProtocolConfig::Vnc(saved) = config else {
        panic!("vnc config");
    };
    assert_eq!(saved.host, "kvm");
    assert_eq!(
        saved.display_settings().security,
        VncSecurityPreference::VeNCrypt
    );
    assert_eq!(saved.display.username.as_deref(), Some("ops"));
    assert!(saved.display_settings().view_only);
    assert_eq!(saved.display_settings().scale, VncScaleMode::Actual);
    assert_eq!(saved.display_settings().clipboard, VncClipboard::Both);
    assert!(
        !saved.display_settings().allow_plaintext_credentials,
        "the locked opt-in stays as stored"
    );
    assert_eq!(
        ProtocolForms::from_config(&ProtocolConfig::Vnc(saved))
            .vnc
            .username,
        "ops"
    );
}

#[test]
fn switching_protocol_drafts_keeps_what_was_typed() {
    let mut forms = ProtocolForms::default();
    forms.edit(ProtocolEdit::Serial(SerialEdit::Device("COM9".to_owned())));
    forms.edit(ProtocolEdit::Telnet(TelnetEdit::TerminalType(
        "vt220".to_owned(),
    )));

    // Editing another protocol's draft leaves these alone.
    forms.edit(ProtocolEdit::Ssh(SshEdit::Auth(SshAuthMethod::Agent)));

    assert_eq!(forms.serial.device, "COM9");
    assert_eq!(forms.telnet.terminal_type, "vt220");
}

/// `config` with the draft written over it, as a save does.
fn saved(forms: &ProtocolForms, config: ProtocolConfig) -> ProtocolConfig {
    let mut config = config;
    forms.apply(&mut config, &none());
    config
}

#[test]
fn an_edited_unit_is_stored_also_at_the_inherited_value_and_a_reset_unsets_it() {
    let blank = blank_config(ProtocolKind::Ssh);
    let mut forms = ProtocolForms::from_config(&blank);
    assert!(!forms.ssh.auth_method.is_set(), "the baseline is inherited");
    assert_eq!(saved(&forms, blank.clone()), blank, "untouched stays unset");

    forms.edit(ProtocolEdit::Ssh(SshEdit::Auth(SshAuthMethod::PublicKey)));
    forms.edit(ProtocolEdit::Ssh(SshEdit::Delegate(false)));
    // The agent row is tri-state: unticking stores an explicit off.
    forms.edit(ProtocolEdit::Ssh(SshEdit::Forwarding(
        ForwardingEdit::Agent(false),
    )));
    let changed = saved(&forms, blank.clone());
    let ssh = changed.ssh().expect("ssh");
    assert_eq!(ssh.auth_method, Some(SshAuthMethod::PublicKey));
    assert_eq!(ssh.options.delegate_credentials, Some(false));
    assert_eq!(ssh.options.agent_forwarding, Some(false));
    assert_eq!(ssh.transfer_mode, None, "an untouched unit stays unset");

    forms.edit(ProtocolEdit::Reset(FieldId::SshAuthMethod));
    forms.edit(ProtocolEdit::Reset(FieldId::SshDelegation));
    forms.edit(ProtocolEdit::Reset(FieldId::AgentForwarding));
    assert_eq!(saved(&forms, blank.clone()), blank, "reset: unset again");
}

#[test]
fn a_unit_stored_at_the_baseline_stays_stored() {
    let mut stored = blank_ssh(22);
    stored.auth_method = Some(SshAuthMethod::PublicKey);
    stored.transfer_mode = Some(TransferMode::Sftp);
    let config = ProtocolConfig::Ssh(stored);
    let forms = ProtocolForms::from_config(&config);
    assert_eq!(saved(&forms, config.clone()), config);
}

#[test]
fn a_new_telnet_session_inherits_the_baseline_terminal_type_and_an_old_one_keeps_its_own() {
    let blank = blank_config(ProtocolKind::Telnet);
    let forms = ProtocolForms::from_config(&blank);
    assert!(!forms.telnet.terminal_type.is_set());
    let ProtocolConfig::Telnet(new) = saved(&forms, blank) else {
        panic!("telnet");
    };
    assert_eq!(new.terminal_type, None);
    assert_eq!(new.settings().terminal_type, "xterm-256color");

    let old = ProtocolConfig::Telnet(TelnetSessionConfig {
        terminal_type: Some("xterm".to_owned()),
        ..new
    });
    let forms = ProtocolForms::from_config(&old);
    assert_eq!(saved(&forms, old.clone()), old);
}

#[test]
fn serial_and_ftp_units_follow_the_same_rule() {
    let serial = blank_config(ProtocolKind::Serial);
    let mut forms = ProtocolForms::from_config(&serial);
    assert_eq!(saved(&forms, serial.clone()), serial);
    forms.edit(ProtocolEdit::Serial(SerialEdit::BaudRate(
        "9600".to_owned(),
    )));
    let ProtocolConfig::Serial(changed) = saved(&forms, serial.clone()) else {
        panic!("serial");
    };
    assert_eq!(changed.baud_rate, Some(9600));
    assert_eq!(changed.parity, None);

    let ftp = blank_config(ProtocolKind::Ftp);
    let mut forms = ProtocolForms::from_config(&ftp);
    assert_eq!(saved(&forms, ftp.clone()), ftp);
    forms.edit(ProtocolEdit::Ftp(FtpEdit::Passive(false)));
    let ProtocolConfig::Ftp(changed) = saved(&forms, ftp) else {
        panic!("ftp");
    };
    assert_eq!((changed.security, changed.passive), (None, Some(false)));
}

#[test]
fn an_untouched_form_of_every_protocol_builds_a_config_with_no_unit_written() {
    for kind in ProtocolKind::ALL {
        let blank = blank_config(kind);
        let forms = ProtocolForms::from_config(&blank);

        assert_eq!(saved(&forms, blank.clone()), blank, "{kind:?}");
        assert_eq!(
            saved(&ProtocolForms::default(), blank.clone()),
            blank,
            "{kind:?} from a new form"
        );
    }
}

/// One edit per unit row of the protocol tabs, each to an explicit value, with the kind it
/// belongs to.
fn unit_edits() -> Vec<(ProtocolKind, ProtocolEdit)> {
    use ProtocolKind::{Ftp, Rdp, Scp, Serial, Sftp, Ssh, Telnet, Vnc};
    let (rdp, vnc) = (ProtocolEdit::Rdp, ProtocolEdit::Vnc);
    vec![
        (Ssh, ProtocolEdit::Ssh(SshEdit::Username(String::new()))),
        (Ssh, ProtocolEdit::Ssh(SshEdit::Auth(SshAuthMethod::Agent))),
        (Ssh, ProtocolEdit::Ssh(SshEdit::Delegate(false))),
        (
            Ssh,
            ProtocolEdit::Ssh(SshEdit::Transfer(TransferMode::Sftp)),
        ),
        (
            Ssh,
            ProtocolEdit::Ssh(SshEdit::Forwarding(ForwardingEdit::Agent(false))),
        ),
        (
            Telnet,
            ProtocolEdit::Telnet(TelnetEdit::TerminalType("xterm".into())),
        ),
        (
            Serial,
            ProtocolEdit::Serial(SerialEdit::BaudRate("115200".into())),
        ),
        (
            Serial,
            ProtocolEdit::Serial(SerialEdit::DataBits(DataBits::Eight)),
        ),
        (
            Serial,
            ProtocolEdit::Serial(SerialEdit::Parity(Parity::None)),
        ),
        (
            Serial,
            ProtocolEdit::Serial(SerialEdit::StopBits(StopBits::One)),
        ),
        (
            Serial,
            ProtocolEdit::Serial(SerialEdit::FlowControl(FlowControl::None)),
        ),
        (Vnc, vnc(VncEdit::Security(VncSecurityPreference::Auto))),
        (Vnc, vnc(VncEdit::Username(String::new()))),
        (Vnc, vnc(VncEdit::Plaintext(false))),
        (Vnc, vnc(VncEdit::ViewOnly(false))),
        (Vnc, vnc(VncEdit::Scale(VncScaleMode::Fit))),
        (Vnc, vnc(VncEdit::Clipboard(VncClipboard::Off))),
        (Vnc, vnc(VncEdit::ActionBar(true))),
        (Rdp, rdp(RdpEdit::Nla(true))),
        (Rdp, rdp(RdpEdit::Scale(String::new()))),
        (
            Rdp,
            rdp(RdpEdit::Monitors(monitor_picker::Message::Span(false))),
        ),
        (Rdp, rdp(RdpEdit::Clipboard(ClipboardSharing::Both))),
        (Rdp, rdp(RdpEdit::DriveFolder(String::new()))),
        (Rdp, rdp(RdpEdit::SmartCardReader(None))),
        (Rdp, rdp(RdpEdit::WebAuthn(false))),
        (Rdp, rdp(RdpEdit::WebAuthnPrompt(true))),
        (Rdp, rdp(RdpEdit::AudioOutput(false))),
        (Rdp, rdp(RdpEdit::H264(false))),
        (Rdp, rdp(RdpEdit::GraphicsPipeline(false))),
        (Rdp, rdp(RdpEdit::ActionBar(true))),
        (Rdp, rdp(RdpEdit::ActionBarPosition(RdpBarPosition::Left))),
        (Rdp, rdp(RdpEdit::GatewayMode(GatewayMode::None))),
        (
            Ftp,
            ProtocolEdit::Ftp(FtpEdit::Security(FtpSecurity::ExplicitTls)),
        ),
        (Ftp, ProtocolEdit::Ftp(FtpEdit::Username(String::new()))),
        (Ftp, ProtocolEdit::Ftp(FtpEdit::Passive(true))),
    ]
    .into_iter()
    .chain(
        [Ssh, Sftp, Scp, Telnet, Vnc, Rdp, Ftp]
            .into_iter()
            .flat_map(|kind| {
                [
                    ConnectEdit::Timeout("10".into()),
                    ConnectEdit::Attempts("3".into()),
                ]
                .map(|edit| (kind, ProtocolEdit::Connect(edit)))
            }),
    )
    .chain(
        [Ssh, Sftp, Scp, Ftp]
            .into_iter()
            .map(|kind| (kind, ProtocolEdit::Transfer(TransferLimit::default()))),
    )
    .collect()
}

#[test]
fn every_unit_row_stores_an_edit_even_at_the_inherited_value_and_a_reset_unsets_it() {
    let cases = unit_edits();
    for field in UNIT_FIELDS {
        assert!(
            cases.iter().any(|(_, edit)| edit.field() == field),
            "{field:?} has a case"
        );
    }
    for (kind, edit) in cases {
        let field = edit.field();
        let blank = blank_config(kind);
        let mut forms = ProtocolForms::from_config(&blank);

        forms.edit(edit.clone());

        assert_ne!(saved(&forms, blank.clone()), blank, "{edit:?} is stored");
        let errors = forms.validate(kind, &none());
        assert!(errors.iter().all(|error| error.field != field), "{edit:?}");
        let reopened = ProtocolForms::from_config(&saved(&forms, blank.clone()));
        assert_eq!(reopened, forms, "{edit:?} reads back as set");

        forms.edit(ProtocolEdit::reset(field).expect("a unit field"));

        assert_eq!(saved(&forms, blank.clone()), blank, "{edit:?} then a reset");
    }
}

#[test]
fn copying_a_unit_field_carries_its_edit_to_a_blank_form() {
    for (kind, edit) in unit_edits() {
        let field = edit.field();
        let blank = ProtocolForms::from_config(&blank_config(kind));
        let mut source = blank.clone();
        source.edit(edit.clone());
        assert_ne!(source, blank, "{edit:?} changes the source");

        let mut target = blank.clone();
        assert!(target.copy_field(field, &source), "{field:?} is owned");

        assert_eq!(target, source, "{edit:?} is copied whole");
    }
}

#[test]
fn every_protocol_unit_field_is_owned_by_some_form() {
    let source = ProtocolForms::default();
    for field in UNIT_FIELDS.into_iter().chain([
        FieldId::Forwarding,
        FieldId::X11,
        FieldId::SshAlgorithms,
        FieldId::SshSmartCardKey,
        FieldId::SshPortKnock,
    ]) {
        assert!(
            ProtocolForms::default().copy_field(field, &source),
            "{field:?} has no copy_field owner"
        );
    }
    assert!(
        !ProtocolForms::default().copy_field(FieldId::Name, &source),
        "a field no unit owns is rejected"
    );
}

#[test]
fn an_off_drive_and_smart_card_are_stored_as_the_explicit_off_form() {
    let mut forms = ProtocolForms::default();
    forms.edit(ProtocolEdit::Rdp(RdpEdit::DriveFolder(String::new())));
    forms.edit(ProtocolEdit::Rdp(RdpEdit::SmartCardReader(None)));
    assert!(forms.validate(ProtocolKind::Rdp, &none()).is_empty());

    let mut config = ProtocolConfig::Rdp(stored_rdp());
    forms.apply(&mut config, &none());

    let ProtocolConfig::Rdp(saved) = &config else {
        panic!("rdp config");
    };
    assert_eq!(saved.channels.drive, Some(RdpShare::Off));
    assert_eq!(saved.channels.smartcard, Some(RdpShare::Off));
    assert_eq!(saved.settings().channels(), RdpChannelSettings::default());
    let reopened = ProtocolForms::from_config(&config);
    assert!(reopened.rdp.drive.folder.is_set());
    assert!(reopened.rdp.smartcard.is_set());
    let mut again = config.clone();
    reopened.apply(&mut again, &none());
    assert_eq!(again, config, "the explicit off stays");

    let mut reset = reopened;
    reset.edit(ProtocolEdit::Reset(FieldId::RdpDrive));
    reset.edit(ProtocolEdit::Reset(FieldId::RdpSmartCard));
    reset.apply(&mut again, &none());
    assert_eq!(again, ProtocolConfig::Rdp(stored_rdp()));
}

#[test]
fn locked_units_keep_their_stored_values_and_refuse_a_reset() {
    let stored = SshSessionConfig {
        username: Some("old".into()),
        auth_method: Some(SshAuthMethod::Agent),
        transfer_mode: Some(TransferMode::Scp),
        ..blank_ssh(22)
    };
    let locked = [
        FieldId::SshUsername,
        FieldId::SshAuthMethod,
        FieldId::SshDelegation,
        FieldId::SshTransferMode,
    ];
    let policy = FieldPolicy::locking(locked);
    let mut forms = ProtocolForms::from_config(&ProtocolConfig::Ssh(stored.clone()));
    forms.edit(ProtocolEdit::Ssh(SshEdit::Username("other".into())));
    forms.edit(ProtocolEdit::Ssh(SshEdit::Auth(SshAuthMethod::Password)));
    forms.edit(ProtocolEdit::Ssh(SshEdit::Delegate(true)));
    forms.edit(ProtocolEdit::Ssh(SshEdit::Transfer(TransferMode::Sftp)));

    assert_eq!(saved_ssh(&forms, stored.clone(), &policy), stored);

    let mut form = SessionForm::from_session(
        &super::super::store::test_support::ssh_session(
            "core",
            transitus_core::model::FolderId::random(),
            "10.0.0.1",
        ),
        policy,
    );
    for field in locked {
        assert_eq!(
            form.edit(Edit::Protocol(ProtocolEdit::Reset(field))),
            Err(super::super::form::Rejected(field)),
            "{field:?}"
        );
    }
}

#[test]
fn a_field_the_tab_hides_keeps_its_stored_units() {
    // An SFTP session has no transfer mode row, an RDP one no user name.
    let stored = SshSessionConfig {
        transfer_mode: Some(TransferMode::Scp),
        ..blank_ssh(22)
    };
    let mut forms = ProtocolForms::from_config(&ProtocolConfig::Sftp(stored.clone()));
    forms.edit(ProtocolEdit::Reset(FieldId::SshTransferMode));
    let mut config = ProtocolConfig::Sftp(stored.clone());
    forms.apply(&mut config, &none());
    assert_eq!(config, ProtocolConfig::Sftp(stored));
}

#[test]
fn the_graphics_pipeline_is_set_stored_and_reset_independently_of_h264() {
    let mut forms = ProtocolForms::from_config(&blank_config(ProtocolKind::Rdp));
    forms.edit(ProtocolEdit::Rdp(RdpEdit::GraphicsPipeline(true)));
    let mut config = blank_config(ProtocolKind::Rdp);
    forms.apply(&mut config, &none());
    let ProtocolConfig::Rdp(stored) = &config else {
        unreachable!("an RDP config")
    };
    assert_eq!(stored.channels.graphics_pipeline, Some(true));
    assert_eq!(stored.channels.h264, None);

    forms.edit(ProtocolEdit::Reset(FieldId::RdpGraphicsPipeline));
    forms.apply(&mut config, &none());
    let ProtocolConfig::Rdp(stored) = &config else {
        unreachable!("an RDP config")
    };
    assert_eq!(stored.channels.graphics_pipeline, None);
}

/// The rows as the user sees them.
mod rows {
    use iced::advanced::widget::{Id, Operation};
    use iced::keyboard::key::Named;
    use iced::{Element, Rectangle};
    use transitus_core::model::{
        FolderId, FtpOverrides, FtpProtocolProfile, LoginOverrides, ProtocolProfileId,
        RdpOverrides, RdpProtocolProfile, SerialLineOverrides, SerialProtocolProfile,
        SshConnectionOverrides, SshExtrasOverrides, SshProtocolProfile, TelnetOverrides,
        TelnetProtocolProfile, VncOverrides, VncProtocolProfile,
    };
    use transitus_core::profiles::{ProfileStore, Profiles};

    use super::super::super::profile_mode::ProfileUnits;
    use super::super::super::store::EditorStore;
    use super::super::super::store::test_support::{ssh_session, store_with};
    use super::*;
    use crate::dialogs::keys::harness::Ui;
    use crate::panels::focus_probe::Probe;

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

    fn tab_texts(form: &SessionForm, context: &EditorContext) -> Vec<String> {
        texts(view(&FieldView::new(form, &[]), form, context))
    }

    /// The Telnet terminal type row, which the General tab draws in its Terminal section.
    fn telnet_row(form: &SessionForm) -> Element<'static, Message> {
        telnet_terminal_row(&FieldView::new(form, &[]), &form.protocols().telnet)
    }

    fn caption(value: &str, source: &str) -> String {
        format!("Inherited: {value} (from {source})")
    }

    fn context_in(dir: &std::path::Path) -> EditorContext {
        let store = EditorStore::open(dir).expect("open");
        store.load_data(None, None).expect("load").context
    }

    fn session_of(kind: ProtocolKind, profile: Option<ProtocolProfileId>) -> SessionForm {
        let mut session = ssh_session("core", FolderId::random(), "10.0.0.1");
        session.protocol = blank_config(kind);
        session.protocol_profile = profile;
        SessionForm::from_session(&session, FieldPolicy::default())
    }

    fn quiet_ssh() -> SshProtocolProfile {
        SshProtocolProfile {
            ssh: SshConnectionOverrides {
                auth_method: Some(SshAuthMethod::Agent),
                ..SshConnectionOverrides::default()
            },
            ssh_extras: SshExtrasOverrides {
                transfer_mode: Some(TransferMode::Scp),
                ..SshExtrasOverrides::default()
            },
            login: LoginOverrides {
                user_name: Some("ops".into()),
                ..LoginOverrides::default()
            },
            ..SshProtocolProfile::empty("Quiet".into())
        }
    }

    #[test]
    fn a_row_inherited_from_a_profile_names_it_and_so_does_the_user_name() {
        let (dir, _store) = store_with(&[], &[]);
        let profile = quiet_ssh();
        ProfileStore::<SshProtocolProfile>::open(dir.path())
            .expect("open")
            .save(&profile)
            .expect("save");
        let context = context_in(dir.path());
        let mut form = session_of(ProtocolKind::Ssh, Some(profile.id));
        form.set_parents(context.parents.clone());

        let shown = tab_texts(&form, &context);

        for (value, source) in [
            ("SSH agent", "Quiet"),
            ("ops", "Quiet"),
            (strings::transfer_mode_label(TransferMode::Scp), "Quiet"),
            ("Off", "Built-in"),
        ] {
            assert!(
                shown.contains(&caption(value, source)),
                "{value}: {shown:?}"
            );
        }
        assert!(!shown.contains(&strings::EDITOR_RESET_INHERITED.to_owned()));

        Profiles::<SshProtocolProfile>::open(dir.path())
            .expect("open")
            .set_default(Some(profile.id))
            .expect("default");
        let context = context_in(dir.path());
        let mut by_default = session_of(ProtocolKind::Ssh, None);
        by_default.set_parents(context.parents.clone());
        let shown = tab_texts(&by_default, &context);
        let source = strings::editor_protocol_profile_default_named("Quiet");
        assert!(shown.contains(&caption("ops", &source)), "{shown:?}");
    }
    #[test]
    fn the_rdp_tab_has_an_rd_gateway_section_whose_rows_follow_the_unit() {
        use crate::widgets::annotated::probe::collect;
        use crate::widgets::ui::Part;

        let context = EditorContext::default();
        let mut form = session_of(ProtocolKind::Rdp, None);
        let rdp = |edit| Edit::Protocol(ProtocolEdit::Rdp(edit));

        let parts = collect::<Part, _>(view(&FieldView::new(&form, &[]), &form, &context));
        let title = Part::Collapsible(strings::EDITOR_SECTION_GATEWAY.to_owned(), true);
        assert!(parts.contains(&title), "{parts:?}");
        let shown = tab_texts(&form, &context);
        assert!(
            shown.contains(&caption("None", strings::EDITOR_SOURCE_BUILTIN)),
            "{shown:?}"
        );
        assert!(!shown.contains(&strings::EDITOR_RDP_GATEWAY_HOST.to_owned()));

        form.edit(rdp(RdpEdit::GatewayMode(GatewayMode::Custom)))
            .expect("custom");
        let shown = tab_texts(&form, &context);
        for label in [
            strings::EDITOR_RDP_GATEWAY_HOST,
            strings::EDITOR_RDP_GATEWAY_PORT,
            strings::EDITOR_RDP_GATEWAY_SIGN_IN,
        ] {
            assert!(shown.contains(&label.to_owned()), "{label}: {shown:?}");
        }
        assert!(!shown.contains(&strings::EDITOR_RDP_GATEWAY_VAULT.to_owned()));

        form.edit(rdp(RdpEdit::GatewaySignIn(GatewaySignIn::Vault)))
            .expect("vault");
        let shown = tab_texts(&form, &context);
        assert!(
            shown.contains(&strings::EDITOR_RDP_GATEWAY_VAULT.to_owned()),
            "{shown:?}"
        );

        form.edit(rdp(RdpEdit::GatewayMode(GatewayMode::None)))
            .expect("none");
        let shown = tab_texts(&form, &context);
        assert!(!shown.contains(&strings::EDITOR_RDP_GATEWAY_HOST.to_owned()));
    }

    #[test]
    fn an_inherited_gateway_is_named_by_its_address_and_its_profile() {
        use transitus_core::model::{GatewayCredential, RdpGateway, RdpGatewayChoice};

        let (dir, _store) = store_with(&[], &[]);
        let profile = RdpProtocolProfile {
            rdp: RdpOverrides {
                gateway: Some(RdpGatewayChoice::Via(RdpGateway {
                    host: "gw.example.com".into(),
                    port: None,
                    credential: GatewayCredential::Ask,
                    usage: Default::default(),
                    transport: Default::default(),
                })),
                ..RdpOverrides::default()
            },
            ..RdpProtocolProfile::empty("Desks".into())
        };
        ProfileStore::<RdpProtocolProfile>::open(dir.path())
            .expect("open")
            .save(&profile)
            .expect("save");
        let context = context_in(dir.path());
        let mut form = session_of(ProtocolKind::Rdp, Some(profile.id));
        form.set_parents(context.parents.clone());

        let shown = tab_texts(&form, &context);

        assert!(
            shown.contains(&caption("gw.example.com:443", "Desks")),
            "{shown:?}"
        );
        assert!(
            !shown.contains(&strings::EDITOR_RDP_GATEWAY_HOST.to_owned()),
            "an inherited gateway has no rows of its own"
        );
    }

    #[test]
    fn a_set_row_loses_its_caption_and_offers_a_reset_that_sends_the_protocol_reset() {
        let (dir, _store) = store_with(&[], &[]);
        let context = context_in(dir.path());
        let mut form = session_of(ProtocolKind::Telnet, None);
        form.set_parents(context.parents.clone());
        let inherited = caption("xterm-256color", strings::EDITOR_SOURCE_BUILTIN);
        let reset = strings::EDITOR_RESET_INHERITED.to_owned();
        let stops = |form: &SessionForm| Ui::new(telnet_row(form)).focusables().len();
        let before = texts(telnet_row(&form));
        assert!(before.contains(&inherited), "{before:?}");
        assert!(!before.contains(&reset));
        let unset_stops = stops(&form);

        form.edit(Edit::Protocol(ProtocolEdit::Telnet(
            TelnetEdit::TerminalType("xterm".into()),
        )))
        .expect("edit");

        let after = texts(telnet_row(&form));
        assert!(!after.contains(&inherited), "an explicit xterm: {after:?}");
        assert!(after.contains(&reset));
        assert_eq!(stops(&form), unset_stops + 1, "the reset button");
        let wanted = format!(
            "{:?}",
            Edit::Protocol(ProtocolEdit::Reset(FieldId::TelnetTerminalType))
        );
        let mut sent = Vec::new();
        for stop in 1..=unset_stops + 1 {
            let mut ui = Ui::new(telnet_row(&form));
            for _ in 0..stop {
                ui.tab();
            }
            sent.push(format!("{:?}", ui.tap(Named::Space)));
        }
        assert!(
            sent.iter().any(|messages| messages.contains(&wanted)),
            "{sent:?}"
        );
        let saved = form.new_session_record();
        let ProtocolConfig::Telnet(telnet) = &saved.protocol else {
            panic!("telnet");
        };
        assert_eq!(telnet.terminal_type.as_deref(), Some("xterm"));

        form.edit(Edit::Protocol(ProtocolEdit::Reset(
            FieldId::TelnetTerminalType,
        )))
        .expect("reset");
        assert!(texts(telnet_row(&form)).contains(&inherited));
    }

    #[test]
    fn every_protocol_tab_shows_the_inherited_value_and_source_of_its_rows() {
        let (dir, _store) = store_with(&[], &[]);
        let context = context_in(dir.path());
        let built_in = strings::EDITOR_SOURCE_BUILTIN;
        let cases = [
            (
                ProtocolKind::Ssh,
                vec![
                    caption("Public key", built_in),
                    caption(strings::EDITOR_INHERIT_NONE, built_in),
                    caption("Off", built_in),
                ],
            ),
            (
                ProtocolKind::Serial,
                vec![
                    caption("115200", built_in),
                    caption(strings::data_bits_label(DataBits::Eight), built_in),
                    caption(strings::parity_label(Parity::None), built_in),
                    caption(strings::stop_bits_label(StopBits::One), built_in),
                    caption(strings::flow_control_label(FlowControl::None), built_in),
                ],
            ),
            (
                ProtocolKind::Rdp,
                vec![
                    caption(nla_label(true), built_in),
                    caption(strings::EDITOR_INHERIT_FOLLOW_SCREEN, built_in),
                    caption("5", built_in),
                    caption(
                        strings::vnc_clipboard_label(ClipboardSharing::Both),
                        built_in,
                    ),
                    caption(strings::EDITOR_RDP_DRIVE_NONE, built_in),
                    caption(strings::EDITOR_RDP_SMARTCARD_NONE, built_in),
                ],
            ),
            (
                ProtocolKind::Vnc,
                vec![
                    caption(
                        strings::vnc_security_label(VncSecurityPreference::Auto),
                        built_in,
                    ),
                    caption(strings::vnc_allow_label(false), built_in),
                    caption(strings::vnc_yes_no(false), built_in),
                    caption(strings::vnc_scale_label(VncScaleMode::Fit), built_in),
                    caption(strings::vnc_clipboard_label(VncClipboard::Off), built_in),
                ],
            ),
            (
                ProtocolKind::Ftp,
                vec![
                    caption(
                        strings::ftp_security_label(FtpSecurity::ExplicitTls),
                        built_in,
                    ),
                    caption(strings::on_off_label(true), built_in),
                ],
            ),
        ];
        for (kind, captions) in cases {
            let form = session_of(kind, None);
            let shown = tab_texts(&form, &context);
            for caption in captions {
                assert!(shown.contains(&caption), "{kind:?} {caption}: {shown:?}");
            }
        }
    }

    fn through<P: ProfileUnits + PartialEq + std::fmt::Debug + Clone>(
        profile: P,
        reset: &[FieldId],
    ) -> P {
        let mut copy = profile.clone();
        let mut form = SessionForm::for_profile(&profile, FieldPolicy::default());
        form.write_profile(&mut copy);
        assert_eq!(copy, profile, "untouched writes nothing");
        for &field in reset {
            form.edit(Edit::Protocol(ProtocolEdit::Reset(field)))
                .expect("reset");
        }
        form.write_profile(&mut copy);
        copy
    }

    #[test]
    fn the_protocol_units_of_a_profile_round_trip_and_a_reset_unsets_them() {
        let ssh = quiet_ssh();
        let unset = through(
            ssh.clone(),
            &[
                FieldId::SshAuthMethod,
                FieldId::SshUsername,
                FieldId::SshTransferMode,
            ],
        );
        assert_eq!(unset.ssh.auth_method, None);
        assert_eq!(unset.login.user_name, None);
        assert_eq!(unset.ssh_extras.transfer_mode, None);

        let telnet = TelnetProtocolProfile {
            telnet: TelnetOverrides {
                terminal_type: Some("vt100".into()),
            },
            ..TelnetProtocolProfile::empty("T".into())
        };
        assert_eq!(
            through(telnet.clone(), &[FieldId::TelnetTerminalType]).telnet,
            TelnetOverrides::default()
        );
        let serial = SerialProtocolProfile {
            serial: SerialLineOverrides {
                baud_rate: Some(9600),
                parity: Some(Parity::Even),
                ..SerialLineOverrides::default()
            },
            ..SerialProtocolProfile::empty("S".into())
        };
        let reset = through(serial.clone(), &[FieldId::SerialParity]);
        assert_eq!(reset.serial.parity, None);
        assert_eq!(reset.serial.baud_rate, Some(9600));
        let rdp = RdpProtocolProfile {
            rdp: RdpOverrides {
                security: Some(RdpSecurity::TlsOnly),
                scale: Some(RdpScale::FollowOs),
                clipboard: Some(ClipboardSharing::Off),
                drive: Some(RdpShare::Off),
                smartcard: Some(RdpShare::Off),
                ..RdpOverrides::default()
            },
            ..RdpProtocolProfile::empty("R".into())
        };
        let reset = through(rdp.clone(), &[FieldId::RdpDrive, FieldId::RdpNla]);
        assert_eq!((reset.rdp.drive, reset.rdp.security), (None, None));
        assert_eq!(reset.rdp.smartcard, Some(RdpShare::Off));
        let vnc = VncProtocolProfile {
            vnc: VncOverrides {
                view_only: Some(true),
                scale: Some(VncScaleMode::Fit),
                ..VncOverrides::default()
            },
            login: LoginOverrides {
                user_name: Some("ops".into()),
                ..LoginOverrides::default()
            },
            ..VncProtocolProfile::empty("V".into())
        };
        let reset = through(vnc.clone(), &[FieldId::VncUsername, FieldId::VncViewOnly]);
        assert_eq!(reset.login.user_name, None);
        assert_eq!(reset.vnc.view_only, None);
        assert_eq!(reset.vnc.scale, Some(VncScaleMode::Fit));
        let ftp = FtpProtocolProfile {
            ftp: FtpOverrides {
                security: Some(FtpSecurity::Plain),
                passive: Some(false),
            },
            login: LoginOverrides {
                user_name: Some(String::new()),
                ..LoginOverrides::default()
            },
            ..FtpProtocolProfile::empty("F".into())
        };
        let reset = through(ftp.clone(), &[FieldId::FtpPassive]);
        assert_eq!(reset.ftp.passive, None);
        assert_eq!(reset.login.user_name, Some(String::new()), "explicit none");
    }

    #[test]
    fn a_profile_form_shows_the_telnet_terminal_type_inheriting_from_the_built_in_baseline() {
        let form = SessionForm::for_profile(
            &TelnetProtocolProfile::empty("T".into()),
            FieldPolicy::default(),
        );
        let shown = texts(telnet_row(&form));
        let wanted = caption("xterm-256color", strings::EDITOR_SOURCE_BUILTIN);
        assert!(shown.contains(&wanted), "{shown:?}");

        let set = SessionForm::for_profile(
            &TelnetProtocolProfile {
                telnet: TelnetOverrides {
                    terminal_type: Some("vt100".into()),
                },
                ..TelnetProtocolProfile::empty("T".into())
            },
            FieldPolicy::default(),
        );
        let shown = texts(telnet_row(&set));
        assert!(!shown.contains(&wanted));
        assert!(shown.contains(&strings::EDITOR_RESET_INHERITED.to_owned()));
    }

    fn rdp_profile_with(webauthn: Option<bool>, prompt: Option<bool>) -> RdpProtocolProfile {
        RdpProtocolProfile {
            rdp: RdpOverrides {
                webauthn,
                webauthn_prompt: prompt,
                ..RdpOverrides::default()
            },
            ..RdpProtocolProfile::empty("Desks".into())
        }
    }

    fn stops(form: &SessionForm, context: &EditorContext) -> usize {
        Ui::new(view(&FieldView::new(form, &[]), form, context))
            .focusables()
            .len()
    }

    #[test]
    fn the_webauthn_rows_show_what_a_profile_gives_and_the_prompt_waits_for_redirection() {
        let (dir, _store) = store_with(&[], &[]);
        let profile = rdp_profile_with(Some(true), Some(false));
        ProfileStore::<RdpProtocolProfile>::open(dir.path())
            .expect("open")
            .save(&profile)
            .expect("save");
        let context = context_in(dir.path());
        let mut inheriting = session_of(ProtocolKind::Rdp, Some(profile.id));
        inheriting.set_parents(context.parents.clone());

        let shown = tab_texts(&inheriting, &context);

        assert_eq!(
            shown
                .iter()
                .filter(|text| **text == caption("Yes", "Desks"))
                .count(),
            1,
            "{shown:?}"
        );
        assert_eq!(
            shown
                .iter()
                .filter(|text| **text == caption("No", "Desks"))
                .count(),
            1,
            "the prompt row: {shown:?}"
        );
        for label in [
            strings::EDITOR_RDP_WEBAUTHN,
            strings::EDITOR_RDP_WEBAUTHN_PROMPT,
        ] {
            assert!(shown.contains(&label.to_owned()), "{label}: {shown:?}");
        }

        let mut plain = session_of(ProtocolKind::Rdp, None);
        plain.set_parents(context.parents.clone());
        let off = stops(&plain, &context);
        assert_eq!(
            stops(&inheriting, &context),
            off + 1,
            "the prompt box is only usable while redirection is on"
        );
        plain
            .edit(Edit::Protocol(ProtocolEdit::Rdp(RdpEdit::WebAuthn(true))))
            .expect("on");
        assert_eq!(
            stops(&plain, &context),
            off + 2,
            "the prompt box and the reset of the row just set"
        );
    }

    #[test]
    fn turning_the_prompt_off_shows_the_caution_and_a_locked_row_shows_its_reason() {
        let context = EditorContext::default();
        let mut form = session_of(ProtocolKind::Rdp, None);
        let rdp = |edit| Edit::Protocol(ProtocolEdit::Rdp(edit));
        form.edit(rdp(RdpEdit::WebAuthn(true))).expect("on");
        let warning = strings::EDITOR_RDP_WEBAUTHN_PROMPT_OFF_WARNING.to_owned();
        assert!(!tab_texts(&form, &context).contains(&warning));

        form.edit(rdp(RdpEdit::WebAuthnPrompt(false)))
            .expect("prompt");
        assert!(tab_texts(&form, &context).contains(&warning));

        let mut session = ssh_session("core", FolderId::random(), "10.0.0.1");
        session.protocol = blank_config(ProtocolKind::Rdp);
        if let ProtocolConfig::Rdp(config) = &mut session.protocol {
            config.channels.webauthn = Some(true);
            config.channels.webauthn_prompt = Some(false);
        }
        let policy = FieldPolicy::locking([FieldId::RdpWebAuthnPrompt]);
        let mut locked = SessionForm::from_session(&session, policy);
        let shown = tab_texts(&locked, &context);
        assert!(
            shown.contains(&strings::EDITOR_RDP_WEBAUTHN_PROMPT_LOCKED.to_owned()),
            "{shown:?}"
        );
        assert!(
            !shown.contains(&warning),
            "no caution for a prompt that is forced on"
        );
        assert_eq!(
            locked.field_state(FieldId::RdpWebAuthnPrompt),
            RowState::AdminLocked
        );
        assert!(locked.edit(rdp(RdpEdit::WebAuthnPrompt(false))).is_err());

        let forbidden =
            SessionForm::from_session(&session, FieldPolicy::locking([FieldId::RdpWebAuthn]));
        let shown = tab_texts(&forbidden, &context);
        assert!(
            shown.contains(&strings::EDITOR_RDP_WEBAUTHN_LOCKED.to_owned()),
            "{shown:?}"
        );
    }

    #[test]
    fn both_webauthn_units_saved_in_an_rdp_profile_reach_a_session_that_leaves_them_unset() {
        let mut profile = RdpProtocolProfile::empty("Desks".into());
        let mut form = SessionForm::for_profile(&profile, FieldPolicy::default());
        let rdp = |edit| Edit::Protocol(ProtocolEdit::Rdp(edit));
        form.edit(rdp(RdpEdit::WebAuthn(true)))
            .expect("redirection");
        form.edit(rdp(RdpEdit::WebAuthnPrompt(false)))
            .expect("prompt");
        form.write_profile(&mut profile);
        assert_eq!(profile.rdp.webauthn, Some(true));
        assert_eq!(profile.rdp.webauthn_prompt, Some(false));

        let (dir, _store) = store_with(&[], &[]);
        ProfileStore::<RdpProtocolProfile>::open(dir.path())
            .expect("open")
            .save(&profile)
            .expect("save");
        let context = context_in(dir.path());
        let mut session = session_of(ProtocolKind::Rdp, Some(profile.id));
        session.set_parents(context.parents.clone());

        let shown = tab_texts(&session, &context);

        assert!(shown.contains(&caption("Yes", "Desks")), "{shown:?}");
        assert!(shown.contains(&caption("No", "Desks")), "{shown:?}");
    }
}
