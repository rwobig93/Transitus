use iced::advanced::widget::{Id, Operation};
use iced::{Element, Rectangle};
use transitus_core::model::{
    CleartextOverrides, ConnectThroughOverrides, CredentialChoice, CredentialRef,
    EndpointOverrides, FtpSecurity, LoginOverrides, ProtocolConfig, ProtocolProfileId, ProxyChoice,
    ProxyRef, Session, SshProtocolProfile, VncProtocolProfile,
};
use transitus_core::profiles::{ProfileStore, Profiles};

use super::*;
use crate::dialogs::keys::harness::Ui;
use crate::dialogs::session_editor::form::SessionForm;
use crate::dialogs::session_editor::protocol_tabs::{FtpEdit, ProtocolEdit};
use crate::dialogs::session_editor::store::EditorStore;
use crate::dialogs::session_editor::store::test_support::{folder, ssh_session, store_with};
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

fn general_view<'a>(form: &SessionForm, context: &EditorContext) -> Element<'a, Message> {
    view(
        &FieldView::new(form, &[]),
        context,
        "",
        &EditorIds::default(),
        None,
    )
}

pub(super) fn texts(form: &SessionForm, context: &EditorContext) -> Vec<String> {
    let mut texts = Texts(Vec::new());
    Probe::new(general_view(form, context)).operate(&mut texts);
    texts.0
}

fn caption(value: &str, source: &str) -> String {
    format!("Inherited: {value} (from {source})")
}

fn context_in(dir: &std::path::Path) -> EditorContext {
    EditorStore::open(dir)
        .expect("open")
        .load_data(None, None)
        .expect("load")
        .context
}

fn with_parents(mut form: SessionForm, context: &EditorContext) -> SessionForm {
    form.set_parents(context.parents.clone());
    form
}

/// An SSH session named "core" on 10.0.0.1 that sets no connection unit.
fn inheriting(profile: Option<ProtocolProfileId>) -> Session {
    let mut session = ssh_session("core", folder("Lab", None).id, "10.0.0.1");
    session.protocol_profile = profile;
    if let ProtocolConfig::Ssh(ssh) = &mut session.protocol {
        ssh.port = None;
    }
    session
}

fn save_ssh(dir: &std::path::Path, profile: &SshProtocolProfile, default: bool) {
    ProfileStore::<SshProtocolProfile>::open(dir)
        .expect("open")
        .save(profile)
        .expect("save");
    if default {
        Profiles::<SshProtocolProfile>::open(dir)
            .expect("open")
            .set_default(Some(profile.id))
            .expect("default");
    }
}

fn connection_profile(
    name: &str,
    port: u16,
    credential: CredentialChoice,
    through: ProxyChoice,
) -> SshProtocolProfile {
    SshProtocolProfile {
        endpoint: EndpointOverrides { port: Some(port) },
        login: LoginOverrides {
            credential: Some(credential),
            ..LoginOverrides::default()
        },
        connect_through: ConnectThroughOverrides {
            connect_through: Some(through),
        },
        ..SshProtocolProfile::empty(name.to_owned())
    }
}

#[test]
fn port_credential_and_connect_through_name_the_tier_they_come_from() {
    let (dir, _store) = store_with(&[], &[]);
    let entry = CredentialRef::random();
    let lab = connection_profile(
        "Lab default",
        2200,
        CredentialChoice::Use(entry),
        ProxyChoice::Via(ProxyRef::http("proxy.lab", 3128, None)),
    );
    save_ssh(dir.path(), &lab, true);
    let quiet = connection_profile("Quiet", 2201, CredentialChoice::None, ProxyChoice::Direct);
    save_ssh(dir.path(), &quiet, false);
    let context = context_in(dir.path());
    let shown = |session: &Session, context: &EditorContext| {
        let form = SessionForm::from_session(session, FieldPolicy::default());
        texts(&with_parents(form, context), context)
    };

    let by_default = shown(&inheriting(None), &context);
    let default = "Default (Lab default)";
    for expected in [
        caption("2200", default),
        caption(&strings::credential_unavailable_label(entry), default),
        caption("HTTP proxy: proxy.lab:3128", default),
    ] {
        assert!(by_default.contains(&expected), "{expected}: {by_default:?}");
    }

    let by_name = shown(&inheriting(Some(quiet.id)), &context);
    for expected in [
        caption("2201", "Quiet"),
        caption(strings::EDITOR_NO_CREDENTIAL, "Quiet"),
        caption(strings::jump_kind_label(JumpKind::Direct), "Quiet"),
    ] {
        assert!(by_name.contains(&expected), "{expected}: {by_name:?}");
    }

    let built_in = shown(&inheriting(None), &EditorContext::default());
    for expected in [
        caption("22", "Built-in"),
        caption(strings::EDITOR_NO_CREDENTIAL, "Built-in"),
        caption(strings::jump_kind_label(JumpKind::Direct), "Built-in"),
    ] {
        assert!(built_in.contains(&expected), "{expected}: {built_in:?}");
    }

    let mut own = inheriting(None);
    if let ProtocolConfig::Ssh(ssh) = &mut own.protocol {
        ssh.port = Some(2222);
        ssh.credential = Some(CredentialChoice::None);
        ssh.proxy = Some(ProxyChoice::Direct);
    }
    let set = shown(&own, &context);
    assert!(
        !set.iter()
            .any(|text| text.ends_with(&format!("(from {default})"))
                && text.starts_with("Inherited: 22")),
        "{set:?}"
    );
    for unit in ["2200", "HTTP proxy: proxy.lab:3128"] {
        assert!(!set.contains(&caption(unit, default)), "{unit}: {set:?}");
    }
}

#[test]
fn choosing_the_inherited_kind_starts_from_a_copy_of_the_inherited_hop() {
    let (dir, _store) = store_with(&[], &[]);
    let lab = connection_profile(
        "Lab default",
        22,
        CredentialChoice::None,
        ProxyChoice::Via(ProxyRef::http("proxy.lab", 3128, None)),
    );
    save_ssh(dir.path(), &lab, true);
    let context = context_in(dir.path());
    let mut form = with_parents(
        SessionForm::from_session(&inheriting(None), FieldPolicy::default()),
        &context,
    );

    form.edit(Edit::JumpKind(JumpKind::Http)).expect("http");

    let JumpDraft::Http(draft) = &form.general().jump else {
        panic!("http, got {:?}", form.general().jump);
    };
    assert_eq!(
        (draft.host.as_str(), draft.port.as_str()),
        ("proxy.lab", "3128")
    );

    form.edit(Edit::Inherit(FieldId::Jump)).expect("reset");
    form.edit(Edit::JumpKind(JumpKind::Socks)).expect("socks");
    let JumpDraft::Socks(draft, _) = &form.general().jump else {
        panic!("socks");
    };
    assert_eq!(draft.host, "", "another kind starts empty");
}

fn row_texts(kind: ProtocolKind) -> Vec<String> {
    let mut form = SessionForm::new_session(None, FieldPolicy::default());
    form.edit(Edit::Kind(kind)).expect("kind");
    texts(&form, &EditorContext::default())
}

#[test]
fn the_cleartext_row_shows_for_ftp_and_vnc_only() {
    let label = strings::EDITOR_LABEL_CLEARTEXT_CREDENTIAL.to_owned();
    for kind in [ProtocolKind::Ftp, ProtocolKind::Vnc] {
        assert!(row_texts(kind).contains(&label), "{kind:?}");
    }
    for kind in [
        ProtocolKind::Ssh,
        ProtocolKind::Rdp,
        ProtocolKind::Serial,
        ProtocolKind::Telnet,
    ] {
        assert!(!row_texts(kind).contains(&label), "{kind:?}");
    }
}

/// What pressing Space on each Tab stop of the General tab sends.
fn sent_by_each_stop(form: &SessionForm, context: &EditorContext) -> Vec<String> {
    let ui = || Ui::new(general_view(form, context));
    let stops = ui().focusables().len();
    (1..=stops)
        .map(|stop| {
            let mut ui = ui();
            for _ in 0..stop {
                ui.tab();
            }
            format!("{:?}", ui.tap(iced::keyboard::key::Named::Space))
        })
        .collect()
}

#[test]
fn the_cleartext_row_inherits_with_its_source_and_only_turning_it_on_asks() {
    let (dir, _store) = store_with(&[], &[]);
    let profile = VncProtocolProfile {
        cleartext: CleartextOverrides {
            allow_cleartext_credential: Some(true),
        },
        ..VncProtocolProfile::empty("Lab VNC".to_owned())
    };
    ProfileStore::<VncProtocolProfile>::open(dir.path())
        .expect("open")
        .save(&profile)
        .expect("save");
    let context = context_in(dir.path());
    let mut form = SessionForm::new_session(None, FieldPolicy::default());
    form.edit(Edit::Kind(ProtocolKind::Vnc)).expect("vnc");
    form.edit(Edit::ProtocolProfile(Some(profile.id)))
        .expect("profile");
    let mut form = with_parents(form, &context);
    let stored = |form: &SessionForm| match form.new_session_record().protocol {
        ProtocolConfig::Vnc(config) => config.allow_cleartext_credential,
        other => panic!("vnc, got {other:?}"),
    };

    assert!(texts(&form, &context).contains(&caption("On", "Lab VNC")));
    assert_eq!(stored(&form), None, "inherited is not stored");
    let off = format!("{:?}", Edit::Cleartext(Some(false)));
    assert!(
        sent_by_each_stop(&form, &context)
            .iter()
            .any(|sent| sent.contains(&off)),
        "Tab reaches the box; unticking an inherited on stores off"
    );

    form.edit(Edit::Cleartext(Some(false))).expect("off");
    assert_eq!(stored(&form), Some(false));
    assert!(
        sent_by_each_stop(&form, &context)
            .iter()
            .any(|sent| sent.contains("AskCleartext")),
        "turning it on asks first"
    );

    form.edit(Edit::Inherit(FieldId::CleartextCredential))
        .expect("reset");
    assert_eq!(stored(&form), None);
}

#[test]
fn the_cleartext_row_notes_an_encrypted_ftp_connection() {
    let note = strings::EDITOR_CLEARTEXT_FTP_TLS_NOTE.to_owned();
    let mut form = SessionForm::new_session(None, FieldPolicy::default());
    form.edit(Edit::Kind(ProtocolKind::Ftp)).expect("ftp");
    let security = |form: &mut SessionForm, security| {
        form.edit(Edit::Protocol(ProtocolEdit::Ftp(FtpEdit::Security(
            security,
        ))))
        .expect("security");
    };

    security(&mut form, FtpSecurity::ExplicitTls);
    assert!(texts(&form, &EditorContext::default()).contains(&note));
    security(&mut form, FtpSecurity::Plain);
    assert!(!texts(&form, &EditorContext::default()).contains(&note));
}

#[test]
fn a_locked_connect_through_stays_locked_in_session_and_profile_mode() {
    let policy = || FieldPolicy::locking([FieldId::Jump]);
    let mut stored = inheriting(None);
    if let ProtocolConfig::Ssh(ssh) = &mut stored.protocol {
        ssh.proxy = Some(ProxyChoice::Via(ProxyRef::http("admin.proxy", 3128, None)));
    }
    let session = SessionForm::from_session(&stored, policy());
    let profile = SessionForm::for_profile(&SshProtocolProfile::empty("P".to_owned()), policy());
    for mut form in [session, profile] {
        assert_eq!(form.field_state(FieldId::Jump), RowState::AdminLocked);
        assert!(form.edit(Edit::Inherit(FieldId::Jump)).is_err());
        assert!(form.edit(Edit::JumpKind(JumpKind::Direct)).is_err());
        let shown = texts(&form, &EditorContext::default());
        assert!(
            shown.contains(&strings::LOCKED_BADGE.to_owned()),
            "{shown:?}"
        );
    }
}

#[test]
fn tab_reaches_the_reset_buttons_of_set_connection_units() {
    let mut form = SessionForm::new_session(None, FieldPolicy::default());
    let context = EditorContext::default();
    let stops = |form: &SessionForm| Ui::new(general_view(form, &context)).focusables().len();
    let before = stops(&form);

    form.edit(Edit::Port("2222".to_owned())).expect("port");
    form.edit(Edit::Credential(None)).expect("credential");
    form.edit(Edit::JumpKind(JumpKind::Direct)).expect("direct");

    assert_eq!(stops(&form), before + 3, "one reset button per unit");
    let reset = format!("{:?}", Edit::Inherit(FieldId::Jump));
    assert!(
        sent_by_each_stop(&form, &context)
            .iter()
            .any(|sent| sent.contains(&reset))
    );
}
