use transitus_core::model::{ProxyRef, SshAuthMethod, SshSessionConfig, TerminalSettings};
use transitus_core::profiles::protocol::FieldSource;

use super::*;
use crate::dialogs::session_editor::form::SessionForm;
use crate::dialogs::session_editor::store::{FolderInfo, SessionInfo};

struct Known {
    folders: Vec<FolderId>,
    sessions: Vec<(SessionId, Option<SessionId>)>,
}

impl References for Known {
    fn has_folder(&self, id: FolderId) -> bool {
        self.folders.contains(&id)
    }
    fn has_session(&self, id: SessionId) -> bool {
        self.sessions.iter().any(|(s, _)| *s == id)
    }
}

fn valid(folder: FolderId) -> (GeneralForm, Known) {
    let mut form = GeneralForm::new_session(Some(folder));
    form.name = "core-sw-1".to_owned();
    form.host = "10.0.0.1".to_owned();
    (
        form,
        Known {
            folders: vec![folder],
            sessions: Vec::new(),
        },
    )
}

fn errors(form: &GeneralForm, refs: &Known) -> Vec<FormError> {
    form.validate(SessionId::random(), &FieldPolicy::default(), refs)
}

#[test]
fn the_description_and_notes_round_trip_through_the_form() {
    use crate::dialogs::session_editor::store::test_support::ssh_session;

    let mut stored = ssh_session("core", FolderId::random(), "10.0.0.1");
    stored.description = "Core switch".to_owned();
    stored.notes = "Rack 4\nvia the lab jump\n".to_owned();

    let form = GeneralForm::from_session(&stored);
    let mut written = ssh_session("other", FolderId::random(), "10.0.0.9");
    form.apply(&mut written, &FieldPolicy::default());

    assert_eq!(form.description, "Core switch");
    assert_eq!(form.notes, "Rack 4\nvia the lab jump\n");
    assert_eq!(written.description, stored.description);
    assert_eq!(written.notes, stored.notes);
}

#[test]
fn the_description_is_stored_as_one_trimmed_line_and_the_notes_as_typed() {
    use crate::dialogs::session_editor::store::test_support::ssh_session;

    let (mut form, _) = valid(FolderId::random());
    form.description = "  Core switch  ".to_owned();
    form.notes = "  a\n\nb  ".to_owned();
    let mut session = ssh_session("core", FolderId::random(), "10.0.0.1");

    form.apply(&mut session, &FieldPolicy::default());

    assert_eq!(session.description, "Core switch");
    assert_eq!(session.notes, "  a\n\nb  ");
}

#[test]
fn a_form_without_them_clears_the_stored_description_and_notes() {
    use crate::dialogs::session_editor::store::test_support::ssh_session;

    let (form, _) = valid(FolderId::random());
    let mut session = ssh_session("core", FolderId::random(), "10.0.0.1");
    session.description = "old".to_owned();
    session.notes = "old".to_owned();

    form.apply(&mut session, &FieldPolicy::default());

    assert_eq!(
        (session.description.as_str(), session.notes.as_str()),
        ("", "")
    );
}

#[test]
fn a_complete_form_has_no_errors() {
    let (form, refs) = valid(FolderId::random());

    assert!(errors(&form, &refs).is_empty());
}

#[test]
fn a_missing_name_or_host_is_reported_on_its_field() {
    let (mut form, refs) = valid(FolderId::random());
    form.name = "   ".to_owned();
    form.host = String::new();

    let found = errors(&form, &refs);

    assert_eq!(
        found,
        vec![
            FormError::new(
                FieldId::Name,
                ErrorKind::Name(crate::panels::session_tree::NameError::Empty)
            ),
            FormError::new(FieldId::Host, ErrorKind::HostEmpty),
        ]
    );
}

#[test]
fn a_port_outside_1_to_65535_is_refused() {
    let (mut form, refs) = valid(FolderId::random());
    for bad in ["0", "65536", "-1", "abc", "", "22.5"] {
        form.port = Some(bad.to_owned());
        assert_eq!(
            errors(&form, &refs),
            vec![FormError::new(FieldId::Port, ErrorKind::PortInvalid)],
            "port `{bad}`"
        );
    }
    for good in ["1", "22", " 65535 "] {
        form.port = Some(good.to_owned());
        assert!(errors(&form, &refs).is_empty(), "port `{good}`");
    }
    form.port = None;
    assert!(errors(&form, &refs).is_empty(), "an inherited port");
}

#[test]
fn hosts_with_separators_or_a_stray_colon_are_refused() {
    let (mut form, refs) = valid(FolderId::random());
    for bad in ["ssh://h", "user@h", "a b", "h:22", "[::1]", "a/b"] {
        form.host = bad.to_owned();
        assert_eq!(
            errors(&form, &refs),
            vec![FormError::new(FieldId::Host, ErrorKind::HostInvalid)],
            "host `{bad}`"
        );
    }
    for good in ["router.example.com", "10.0.0.1", "2001:db8::1", " host "] {
        form.host = good.to_owned();
        assert!(errors(&form, &refs).is_empty(), "host `{good}`");
    }
}

#[test]
fn a_session_may_sit_at_the_top_level_but_not_in_a_missing_folder() {
    let (mut form, refs) = valid(FolderId::random());
    form.folder = None;
    assert!(errors(&form, &refs).is_empty());

    form.folder = Some(FolderId::random());
    assert_eq!(
        errors(&form, &refs),
        vec![FormError::new(FieldId::Folder, ErrorKind::FolderMissing)]
    );
}

#[test]
fn choosing_the_top_level_takes_a_saved_session_out_of_its_folder() {
    let mut saved = stored_ssh(None, None);
    let mut form = GeneralForm::from_session(&saved);
    assert!(saved.folder.is_some() && form.folder == saved.folder);

    form.folder = None;
    form.apply(&mut saved, &FieldPolicy::default());

    assert_eq!(saved.folder, None);
    assert_eq!(GeneralForm::from_session(&saved).folder, None);
}

#[test]
fn a_serial_session_needs_no_host_or_port() {
    let (mut form, refs) = valid(FolderId::random());
    form.set_protocol(ProtocolKind::Serial);
    form.host = String::new();
    form.port = Some("junk".to_owned());

    assert!(errors(&form, &refs).is_empty());
}

#[test]
fn an_inherited_port_follows_the_new_protocol_and_a_typed_one_stays() {
    let mut form = SessionForm::new_session(None, FieldPolicy::default());
    let port = |form: &SessionForm| form.resolution().port().expect("a port");
    assert_eq!(form.general().port, None);
    assert_eq!(port(&form).value, 22);
    assert_eq!(port(&form).source, FieldSource::BuiltIn);

    form.edit(Edit::Kind(ProtocolKind::Telnet)).expect("telnet");
    assert_eq!(port(&form).value, 23);

    form.edit(Edit::Port("2323".to_owned())).expect("port");
    form.edit(Edit::Kind(ProtocolKind::Rdp)).expect("rdp");
    assert_eq!(form.general().port.as_deref(), Some("2323"));
    assert_eq!(port(&form).value, 2323);
    assert_eq!(port(&form).source, FieldSource::Session);
}

#[test]
fn a_jump_host_may_not_be_the_session_itself() {
    let (mut form, mut refs) = valid(FolderId::random());
    let me = SessionId::random();
    refs.sessions.push((me, None));
    form.jump = JumpDraft::Session(me);

    let found = form.validate(me, &FieldPolicy::default(), &refs);

    assert_eq!(
        found,
        vec![FormError::new(FieldId::JumpSession, ErrorKind::JumpSelf)]
    );
}

#[test]
fn a_jump_host_that_no_longer_exists_is_refused() {
    let (mut form, refs) = valid(FolderId::random());
    form.jump = JumpDraft::Session(SessionId::random());

    assert_eq!(
        errors(&form, &refs),
        vec![FormError::new(FieldId::JumpSession, ErrorKind::JumpMissing)]
    );
}

#[test]
fn an_unrelated_existing_jump_host_is_accepted() {
    let (mut form, mut refs) = valid(FolderId::random());
    let bastion = SessionId::random();
    refs.sessions.push((bastion, None));
    form.jump = JumpDraft::Session(bastion);

    assert!(errors(&form, &refs).is_empty());
}

fn stored_ssh(proxy: Option<ProxyRef>, credential: Option<CredentialRef>) -> Session {
    Session {
        accent: None,
        id: SessionId::random(),
        name: "sw".to_owned(),
        folder: Some(FolderId::random()),
        tags: vec!["t".to_owned()],
        protocol: ProtocolConfig::Ssh(SshSessionConfig {
            host: "h".to_owned(),
            port: Some(22),
            auth_method: Some(SshAuthMethod::Agent),
            algorithm_profile: None,
            credential: credential.map(Into::into),
            proxy: proxy.map(Into::into),
            transfer_mode: Some(transitus_core::model::TransferMode::default()),
            ..Default::default()
        }),
        schema_version: Session::SCHEMA_VERSION,
        description: String::new(),
        notes: String::new(),
        protocol_profile: None,
        terminal: TerminalSettings::default(),
        order: None,
    }
}

#[test]
fn a_stored_http_proxy_loads_into_its_fields_and_saves_unchanged() {
    let credential = CredentialRef::random();
    let proxy = ProxyRef::Http {
        host: "proxy.example".to_owned(),
        port: 3128,
        credential: Some(credential),
        username: Some("svc-net".to_owned()),
    };
    let stored = stored_ssh(Some(proxy.clone()), None);
    let mut form = GeneralForm::from_session(&stored);
    let JumpDraft::Http(draft) = &form.jump else {
        panic!("an http draft, got {:?}", form.jump);
    };
    assert_eq!(draft.host, "proxy.example");
    assert_eq!(draft.port, "3128");
    assert_eq!(draft.username, "svc-net");
    assert_eq!(draft.credential, Some(credential));

    let mut saved = stored.clone();
    form.apply(&mut saved, &FieldPolicy::default());
    assert_eq!(saved, stored);

    form.jump = JumpDraft::None;
    form.apply(&mut saved, &FieldPolicy::default());
    assert_eq!(saved.protocol.proxy(), None);
}

#[test]
fn a_stored_socks_proxy_keeps_its_version_and_user_name() {
    for version in [SocksVersion::V5, SocksVersion::V4, SocksVersion::V4a] {
        let proxy = ProxyRef::Socks {
            host: "socks.example".to_owned(),
            port: 1080,
            credential: None,
            username: Some("ident".to_owned()),
            version,
        };
        let stored = stored_ssh(Some(proxy), None);
        let form = GeneralForm::from_session(&stored);
        let JumpDraft::Socks(draft, loaded) = &form.jump else {
            panic!("a socks draft, got {:?}", form.jump);
        };
        assert_eq!((draft.username.as_str(), *loaded), ("ident", version));

        let mut saved = stored.clone();
        form.apply(&mut saved, &FieldPolicy::default());
        assert_eq!(saved, stored, "{version:?}");
    }
}

#[test]
fn a_proxy_without_a_user_name_stores_none_and_the_edited_fields_are_written() {
    let (mut form, refs) = valid(FolderId::random());
    form.set_jump_kind(JumpKind::Socks, None);
    for edit in [
        ProxyEdit::Host(" socks.example ".to_owned()),
        ProxyEdit::Port("9050".to_owned()),
        ProxyEdit::Version(SocksVersion::V4a),
    ] {
        form.jump.edit_proxy(edit);
    }
    assert!(errors(&form, &refs).is_empty());

    let mut saved = stored_ssh(None, None);
    form.apply(&mut saved, &FieldPolicy::default());

    let mut expected = ProxyRef::socks("socks.example", 9050, None);
    if let ProxyRef::Socks { version, .. } = &mut expected {
        *version = SocksVersion::V4a;
    }
    assert_eq!(saved.protocol.proxy(), Some(&expected));
}

#[test]
fn every_network_protocol_can_connect_through_a_proxy() {
    for protocol in [ProtocolKind::Telnet, ProtocolKind::Rdp, ProtocolKind::Vnc] {
        let (mut form, refs) = valid(FolderId::random());
        form.set_protocol(protocol);
        form.set_jump_kind(JumpKind::Http, None);
        form.jump
            .edit_proxy(ProxyEdit::Host("proxy.example".to_owned()));
        assert!(errors(&form, &refs).is_empty(), "{protocol:?}");

        let mut session = stored_ssh(None, None);
        session.protocol = super::super::protocol_tabs::blank_config(protocol);
        form.apply(&mut session, &FieldPolicy::default());

        assert_eq!(
            session.protocol.proxy(),
            Some(&ProxyRef::http("proxy.example", 8080, None)),
            "{protocol:?}"
        );
    }
}

#[test]
fn each_proxy_field_reports_its_own_error() {
    let (mut form, refs) = valid(FolderId::random());
    form.set_jump_kind(JumpKind::Http, None);
    let found = |form: &GeneralForm| errors(form, &refs);

    assert_eq!(
        found(&form),
        vec![FormError::new(
            FieldId::ProxyHost,
            ErrorKind::ProxyHostEmpty
        )]
    );

    form.jump.edit_proxy(ProxyEdit::Host("a b".to_owned()));
    assert_eq!(
        found(&form),
        vec![FormError::new(
            FieldId::ProxyHost,
            ErrorKind::ProxyHostInvalid
        )]
    );

    form.jump
        .edit_proxy(ProxyEdit::Host("proxy.example".to_owned()));
    for bad in ["0", "65536", "x", ""] {
        form.jump.edit_proxy(ProxyEdit::Port(bad.to_owned()));
        assert_eq!(
            found(&form),
            vec![FormError::new(
                FieldId::ProxyPort,
                ErrorKind::ProxyPortInvalid
            )],
            "port `{bad}`"
        );
    }

    form.jump.edit_proxy(ProxyEdit::Port("3128".to_owned()));
    for bad in ["a".repeat(256), "bad\nname".to_owned()] {
        form.jump.edit_proxy(ProxyEdit::User(bad));
        assert_eq!(
            found(&form),
            vec![FormError::new(
                FieldId::ProxyUser,
                ErrorKind::ProxyUserInvalid
            )]
        );
    }
    form.jump.edit_proxy(ProxyEdit::User("a".repeat(255)));
    assert!(found(&form).is_empty(), "255 bytes are allowed");
}

#[test]
fn a_credential_with_socks_4_or_4a_is_refused_but_not_with_socks_5_or_http() {
    let (mut form, refs) = valid(FolderId::random());
    form.set_jump_kind(JumpKind::Socks, None);
    form.jump
        .edit_proxy(ProxyEdit::Host("socks.example".to_owned()));
    form.jump
        .edit_proxy(ProxyEdit::Credential(Some(CredentialRef::random())));

    assert!(
        errors(&form, &refs).is_empty(),
        "SOCKS 5 carries a password"
    );
    for version in [SocksVersion::V4, SocksVersion::V4a] {
        form.jump.edit_proxy(ProxyEdit::Version(version));
        assert_eq!(
            errors(&form, &refs),
            vec![FormError::new(
                FieldId::ProxyCredential,
                ErrorKind::ProxyCredentialWithSocks4
            )],
            "{version:?}"
        );
    }

    form.set_jump_kind(JumpKind::Http, None);
    assert!(errors(&form, &refs).is_empty(), "HTTP carries a password");
}

#[test]
fn switching_to_direct_clears_the_proxy_and_switching_between_proxies_carries_the_draft() {
    let stored = stored_ssh(Some(ProxyRef::http("proxy.example", 8080, None)), None);
    let mut form = GeneralForm::from_session(&stored);
    form.jump.edit_proxy(ProxyEdit::User("svc".to_owned()));

    form.set_jump_kind(JumpKind::Socks, None);
    let JumpDraft::Socks(draft, version) = &form.jump else {
        panic!("socks");
    };
    assert_eq!(
        (
            draft.host.as_str(),
            draft.port.as_str(),
            draft.username.as_str()
        ),
        ("proxy.example", "1080", "svc"),
        "host and user carry over, the default port follows"
    );
    assert_eq!(*version, SocksVersion::V5);

    form.set_jump_kind(JumpKind::Direct, None);
    let mut saved = stored.clone();
    form.apply(&mut saved, &FieldPolicy::default());
    assert_eq!(saved.protocol.proxy(), None);

    form.set_jump_kind(JumpKind::Http, None);
    let JumpDraft::Http(blank) = &form.jump else {
        panic!("http");
    };
    assert_eq!(*blank, ProxyDraft::blank(JumpKind::Http), "a fresh hop");
}

#[test]
fn choosing_another_session_needs_a_session_before_saving() {
    let (mut form, refs) = valid(FolderId::random());
    form.set_jump_kind(JumpKind::Session, None);

    assert_eq!(
        errors(&form, &refs),
        vec![FormError::new(FieldId::JumpSession, ErrorKind::JumpMissing)]
    );
    let mut saved = stored_ssh(Some(ProxyRef::http("p", 1, None)), None);
    form.apply(&mut saved, &FieldPolicy::default());
    assert_eq!(
        saved.protocol.proxy(),
        Some(&ProxyRef::http("p", 1, None)),
        "an unfinished choice writes nothing"
    );
}

#[test]
fn a_locked_field_is_not_written() {
    let stored = stored_ssh(None, None);
    let mut form = GeneralForm::from_session(&stored);
    form.host = "changed.example".to_owned();
    form.jump = JumpDraft::Session(SessionId::random());
    let policy = FieldPolicy::locking([FieldId::Jump]);

    let mut saved = stored.clone();
    form.apply(&mut saved, &policy);

    let ProtocolConfig::Ssh(config) = &saved.protocol else {
        panic!("ssh config");
    };
    assert_eq!(config.host, "changed.example");
    assert_eq!(
        config.proxy, None,
        "the locked jump host keeps its stored value"
    );
}

#[test]
fn a_locked_proxy_is_neither_written_validated_nor_edited() {
    let stored_proxy = ProxyRef::http("admin.example", 3128, None);
    let stored = stored_ssh(Some(stored_proxy.clone()), None);
    let mut form = GeneralForm::from_session(&stored);
    form.set_jump_kind(JumpKind::Socks, None);
    let policy = FieldPolicy::locking([FieldId::Jump]);
    let (_, refs) = valid(FolderId::random());
    form.jump.edit_proxy(ProxyEdit::Host(String::new()));

    assert!(
        form.validate(SessionId::random(), &policy, &refs)
            .iter()
            .all(|error| error.field != FieldId::ProxyHost),
        "a locked proxy is not validated"
    );
    let mut saved = stored.clone();
    form.apply(&mut saved, &policy);
    assert_eq!(saved.protocol.proxy(), Some(&stored_proxy));

    for field in [
        FieldId::JumpSession,
        FieldId::ProxyHost,
        FieldId::ProxyPort,
        FieldId::ProxyUser,
        FieldId::ProxyCredential,
        FieldId::ProxyVersion,
    ] {
        assert!(!policy.allows(field), "{field:?} follows the lock");
    }
}

#[test]
fn saving_keeps_what_the_form_does_not_hold() {
    let stored = stored_ssh(None, Some(CredentialRef::random()));
    let mut form = GeneralForm::from_session(&stored);
    form.name = "  renamed  ".to_owned();

    let mut saved = stored.clone();
    form.apply(&mut saved, &FieldPolicy::default());

    assert_eq!(saved.name, "renamed");
    assert_eq!(saved.tags, stored.tags);
    assert_eq!(saved.id, stored.id);
    assert_eq!(saved.protocol.credential(), stored.protocol.credential());
}

fn context(sessions: &[(&str, SessionId)], credentials: Vec<CredentialName>) -> EditorContext {
    EditorContext {
        folders: vec![FolderInfo {
            id: FolderId::random(),
            path: "Lab".to_owned(),
        }],
        sessions: sessions
            .iter()
            .map(|(name, id)| SessionInfo::new(*id, *name, "h", None))
            .collect(),
        credentials,
        ..EditorContext::default()
    }
}

#[test]
fn the_jump_picker_never_offers_the_session_itself() {
    let (me, other) = (SessionId::random(), SessionId::random());
    let ctx = context(&[("me", me), ("other", other)], Vec::new());
    let form = GeneralForm::new_session(None);

    let options = jump_options(&form, me, &ctx, "");

    let values: Vec<JumpDraft> = options.options.iter().map(|o| o.value.clone()).collect();
    assert_eq!(values, vec![JumpDraft::Session(other)]);
    assert_eq!(options.hidden, 0);
}

/// `count` sessions named `host-N` on `N.lab.example`, sorted by name as the context holds
/// them.
fn many_sessions(count: usize) -> EditorContext {
    EditorContext {
        sessions: (0..count)
            .map(|n| {
                SessionInfo::new(
                    SessionId::random(),
                    format!("sw-{n:04}"),
                    format!("Core{n}.lab.example"),
                    None,
                )
            })
            .collect(),
        ..EditorContext::default()
    }
}

fn jump_values(choices: &JumpChoices) -> Vec<JumpDraft> {
    choices
        .options
        .iter()
        .map(|choice| choice.value.clone())
        .collect()
}

#[test]
fn the_jump_picker_lists_at_most_twenty_sessions_and_counts_the_rest() {
    let ctx = many_sessions(500);
    let form = GeneralForm::new_session(None);

    let choices = jump_options(&form, SessionId::random(), &ctx, "");

    let sessions = jump_values(&choices)
        .into_iter()
        .filter(|value| matches!(value, JumpDraft::Session(_)))
        .count();
    assert_eq!(sessions, 20);
    assert_eq!(choices.hidden, 480);
}

#[test]
fn the_jump_filter_matches_name_or_host_ignoring_case() {
    let ctx = many_sessions(500);
    let form = GeneralForm::new_session(None);
    let me = SessionId::random();

    let by_host = jump_options(&form, me, &ctx, "  CORE437.LAB ");
    assert_eq!(
        jump_values(&by_host),
        vec![JumpDraft::Session(ctx.sessions[437].id)]
    );
    assert_eq!(by_host.hidden, 0);

    let by_name = jump_options(&form, me, &ctx, "sw-0012");
    assert_eq!(
        jump_values(&by_name),
        vec![JumpDraft::Session(ctx.sessions[12].id)]
    );

    let none = jump_options(&form, me, &ctx, "no such session");
    assert!(jump_values(&none).is_empty());

    let many = jump_options(&form, me, &ctx, "core4");
    assert_eq!(many.hidden, 111 - 20, "core4, core40..49, core400..499");
}

#[test]
fn the_chosen_jump_host_comes_first_whatever_the_filter_and_counts_toward_the_limit() {
    let ctx = many_sessions(500);
    let chosen = ctx.sessions[300].id;
    let mut form = GeneralForm::new_session(None);
    form.jump = JumpDraft::Session(chosen);

    let unfiltered = jump_options(&form, SessionId::random(), &ctx, "");
    assert_eq!(jump_values(&unfiltered)[0], JumpDraft::Session(chosen));
    assert_eq!(unfiltered.options.len(), 20);
    assert_eq!(unfiltered.hidden, 500 - 20);

    let narrowed = jump_options(&form, SessionId::random(), &ctx, "sw-0001");
    assert_eq!(jump_values(&narrowed)[0], JumpDraft::Session(chosen));
    assert_eq!(
        jump_values(&narrowed)
            .iter()
            .filter(|value| **value == JumpDraft::Session(chosen))
            .count(),
        1
    );
}

#[test]
fn a_chosen_jump_host_missing_from_the_index_is_kept_and_labelled() {
    let ctx = many_sessions(3);
    let gone = SessionId::random();
    let mut form = GeneralForm::new_session(None);
    form.jump = JumpDraft::Session(gone);

    let choices = jump_options(&form, SessionId::random(), &ctx, "");

    assert_eq!(jump_values(&choices)[0], JumpDraft::Session(gone));
    assert_eq!(choices.options[0].label, strings::EDITOR_JUMP_MISSING);
}

#[test]
fn the_credential_picker_shows_labels_or_ids_and_keeps_an_unlisted_current_one() {
    let labelled = CredentialRef::random();
    let unnamed = CredentialRef::random();
    let unlisted = CredentialRef::random();
    let ctx = context(
        &[],
        vec![
            CredentialName::new(labelled, Some("prod bastion".to_owned())),
            CredentialName::new(unnamed, None),
        ],
    );

    let options = credential_options(&ctx, Some(unlisted));

    assert_eq!(options.len(), 4);
    assert_eq!(options[0].value, None);
    assert_eq!(options[1].value, Some(labelled));
    assert_eq!(options[1].label, "prod bastion");
    assert_eq!(options[2].label, strings::credential_label(unnamed));
    assert_eq!(options[3].value, Some(unlisted));
    assert_eq!(
        options[3].label,
        strings::credential_unavailable_label(unlisted)
    );
}

#[test]
fn a_vault_that_cannot_be_opened_is_named_and_the_current_credential_kept() {
    let current = CredentialRef::random();
    let ctx = EditorContext {
        vault_unopened: true,
        ..context(&[], Vec::new())
    };

    let options = credential_options(&ctx, Some(current));

    assert_eq!(options.len(), 2);
    assert_eq!(options[1].value, Some(current));
    assert_eq!(
        options[1].label,
        strings::credential_unopened_label(current)
    );

    let form = SessionForm::new_session(None, FieldPolicy::default());
    let shown = super::inherit_tests::texts(&form, &ctx);
    let has = |value: &str| shown.iter().any(|text| text == value);
    assert!(has(strings::EDITOR_VAULT_UNOPENED), "{shown:?}");
    assert!(!has(strings::EDITOR_NO_CREDENTIALS), "{shown:?}");
}

#[test]
fn a_label_that_could_reorder_or_break_the_picker_is_drawn_without_those_characters() {
    let id = CredentialRef::random();
    let ctx = context(
        &[],
        vec![CredentialName::new(
            id,
            Some("\u{202e}yek\u{200b} prod\u{7f}".to_owned()),
        )],
    );

    let options = credential_options(&ctx, None);

    assert_eq!(options[1].label, "yek prod");
}

#[test]
fn the_picker_offers_the_credential_manager() {
    use crate::dialogs::keys::harness::Ui;

    let form = SessionForm::new_session(None, FieldPolicy::default());
    let ctx = context(&[], Vec::new());
    let fields = FieldView::new(&form, &[]);
    let ids = EditorIds::default();
    let mut ui = Ui::new(view(&fields, &ctx, "", &ids, None));
    ui.focus(ids.manage_credentials.clone());
    let pressed: Vec<String> = ui
        .tap(iced::keyboard::key::Named::Enter)
        .iter()
        .map(|message| format!("{message:?}"))
        .collect();
    assert_eq!(pressed, ["ManageCredentials"]);
}

#[test]
fn the_more_sessions_hint_is_framed_under_the_jump_list() {
    use crate::dialogs::keys::harness::natural_height;

    let mut form = SessionForm::new_session(None, FieldPolicy::default());
    form.edit(Edit::JumpKind(JumpKind::Session))
        .expect("the jump host is editable");
    let fields = FieldView::new(&form, &[]);
    let height = |ctx: &EditorContext| natural_height(connect_through(&fields, ctx, ""));

    let added = height(&many_sessions(500)) - height(&many_sessions(10));
    let hint = natural_height(framed(note(strings::editor_jump_more(480))));
    assert!(
        (added - (ROW_GAP + hint)).abs() < 0.5,
        "the hint adds a gap and a framed block: {added}"
    );
}

#[test]
fn a_connection_unit_left_as_stored_keeps_its_form_and_an_edit_stores_it_explicitly() {
    let mut stored = stored_ssh(None, None);
    if let ProtocolConfig::Ssh(ssh) = &mut stored.protocol {
        ssh.port = None;
        ssh.credential = Some(CredentialChoice::None);
        ssh.proxy = Some(ProxyChoice::Direct);
    }
    let form = SessionForm::from_session(&stored, FieldPolicy::default());
    let mut saved = stored.clone();
    form.apply_to(&mut saved);
    assert_eq!(saved, stored, "untouched units keep their stored form");

    let credential = CredentialRef::random();
    let jump = SessionId::random();
    let mut general = GeneralForm::from_session(&stored);
    general.port = Some("2222".to_owned());
    general.credential = CredentialUnit::chosen(Some(credential));
    general.jump = JumpDraft::Session(jump);
    let mut saved = stored.clone();
    general.apply(&mut saved, &FieldPolicy::default());
    let ssh = saved.protocol.ssh().expect("ssh");
    assert_eq!(ssh.port, Some(2222));
    assert_eq!(ssh.credential, Some(CredentialChoice::Use(credential)));
    assert_eq!(ssh.proxy, Some(ProxyChoice::Via(ProxyRef::Session(jump))));

    for field in [FieldId::Port, FieldId::Credential, FieldId::Jump] {
        general.reset(field);
    }
    general.apply(&mut saved, &FieldPolicy::default());
    let ssh = saved.protocol.ssh().expect("ssh");
    assert_eq!(
        (ssh.port, ssh.credential, ssh.proxy.clone()),
        (None, None, None)
    );
}

#[test]
fn an_untouched_new_session_stores_no_connection_unit_and_direct_and_none_are_explicit() {
    let mut form = SessionForm::new_session(None, FieldPolicy::default());
    form.edit(Edit::Name("core".to_owned())).expect("name");
    form.edit(Edit::Host("10.0.0.1".to_owned())).expect("host");

    let untouched = form.new_session_record();
    let ssh = untouched.protocol.ssh().expect("ssh");
    assert_eq!(
        (ssh.port, ssh.credential, ssh.proxy.clone()),
        (None, None, None)
    );
    assert_eq!(ssh.options.forwards, None);

    form.edit(Edit::Credential(None)).expect("none");
    form.edit(Edit::JumpKind(JumpKind::Direct)).expect("direct");
    let explicit = form.new_session_record();
    let ssh = explicit.protocol.ssh().expect("ssh");
    assert_eq!(ssh.credential, Some(CredentialChoice::None));
    assert_eq!(ssh.proxy, Some(ProxyChoice::Direct));
    assert!(!form.general().credential.is_some(), "no vault entry");

    form.edit(Edit::Inherit(FieldId::Credential))
        .expect("reset");
    form.edit(Edit::Inherit(FieldId::Jump)).expect("reset");
    assert_eq!(form.new_session_record().protocol, untouched.protocol);
}

#[test]
fn an_ftp_port_nobody_sets_stays_inherited_and_a_typed_one_is_stored() {
    let mut stored = stored_ssh(None, None);
    stored.protocol = ProtocolConfig::Ftp(transitus_core::model::FtpSessionConfig {
        host: "files".to_owned(),
        port: None,
        security: Some(transitus_core::model::FtpSecurity::ImplicitTls),
        ..Default::default()
    });
    let form = SessionForm::from_session(&stored, FieldPolicy::default());
    let mut saved = stored.clone();
    form.apply_to(&mut saved);
    assert_eq!(saved, stored);
    assert_eq!(form.resolution().port().map(|port| port.value), Some(990));

    let mut general = GeneralForm::from_session(&stored);
    assert_eq!(general.port, None);
    general.port = Some("21".to_owned());
    general.apply(&mut saved, &FieldPolicy::default());
    assert_eq!(saved.protocol.endpoint(), Some(("files", 21)));
}
