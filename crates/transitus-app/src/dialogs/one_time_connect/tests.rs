use iced::keyboard::key::Named;
use transitus_core::model::{
    CredentialRef, FolderId, ProtocolConfig, Session, SessionId, SshSessionConfig, TerminalSettings,
};
use transitus_core::profiles::{PolicyBaseline, ProtocolProfileSet};
use transitus_core::storage::TypedStore;
use zeroize::Zeroizing;

use super::*;
use crate::dialogs::keys::harness::Ui;
use crate::session_lock::CredentialName;

const SECRET: &str = "hunter2-dialog";

fn ssh_session() -> Session {
    Session {
        accent: None,
        id: SessionId::random(),
        name: "core".into(),
        folder: Some(FolderId::random()),
        tags: Vec::new(),
        protocol: ProtocolConfig::Ssh(SshSessionConfig {
            host: "core.lan".into(),
            port: Some(2222),
            username: Some("admin".into()),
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

fn subject() -> OneTimeSubject {
    let session = ssh_session();
    let dir = tempfile::tempdir().expect("tempdir");
    TypedStore::<Session>::open(dir.path(), 5)
        .expect("store")
        .save(&session)
        .expect("save");
    OneTimeSubject::read(
        Some(dir.path()),
        session.id,
        &ProtocolProfileSet::new(&PolicyBaseline::default()),
    )
    .expect("the subject")
}

fn dialog() -> OneTimeConnectDialog {
    OneTimeConnectDialog::new(
        subject(),
        vec!["/keys/id_work".to_owned()],
        SavedCredentials::Locked,
    )
    .expect("a dialog")
}

fn shown_protocols(dialog: &OneTimeConnectDialog) -> Vec<ProfileProtocol> {
    dialog.protocols.iter().map(|choice| choice.0).collect()
}

fn own(dialog: &mut OneTimeConnectDialog, own: bool) {
    let _ = dialog.update(Message::OwnCredential(own));
}

fn enter_password(dialog: &mut OneTimeConnectDialog, password: &str) {
    own(dialog, false);
    let _ = dialog.update(Message::Entry(EntryMessage::Method(EntryMethod::Password)));
    let _ = dialog.update(Message::Entry(EntryMessage::Password(password.to_owned())));
}

#[test]
fn the_protocol_starts_as_the_sessions_and_lists_only_targets() {
    let dialog = dialog();

    assert_eq!(dialog.protocol, ProfileProtocol::Ssh);
    assert_eq!(
        shown_protocols(&dialog),
        [
            ProfileProtocol::Ssh,
            ProfileProtocol::Sftp,
            ProfileProtocol::Scp,
            ProfileProtocol::Telnet,
            ProfileProtocol::Rdp,
            ProfileProtocol::Vnc,
            ProfileProtocol::Ftp,
        ]
    );
}

#[test]
fn the_port_shown_follows_the_protocol_chosen() {
    let mut dialog = dialog();
    let port = |dialog: &OneTimeConnectDialog| dialog.subject.port_for(dialog.protocol);
    assert_eq!(port(&dialog), 2222, "the session's own");

    let _ = dialog.update(Message::Protocol(ProtocolChoice(ProfileProtocol::Scp)));
    assert_eq!(port(&dialog), 2222, "the same family keeps it");

    let _ = dialog.update(Message::Protocol(ProtocolChoice(ProfileProtocol::Rdp)));
    assert_eq!(port(&dialog), 3389);
}

#[test]
fn the_credential_entry_follows_the_protocol_and_starts_with_the_sessions_username() {
    let mut dialog = dialog();
    assert_eq!(
        dialog.entry.method(),
        EntryMethod::Saved,
        "the first method"
    );
    own(&mut dialog, false);
    let _ = dialog.update(Message::Entry(EntryMessage::Method(EntryMethod::KeyFile)));
    let _ = dialog.update(Message::Entry(EntryMessage::Password(SECRET.to_owned())));
    assert_eq!(dialog.entry.method(), EntryMethod::KeyFile);

    let _ = dialog.update(Message::Protocol(ProtocolChoice(ProfileProtocol::Rdp)));
    let _ = dialog.update(Message::Entry(EntryMessage::Method(EntryMethod::KeyFile)));
    assert_ne!(
        dialog.entry.method(),
        EntryMethod::KeyFile,
        "RDP takes no key file"
    );
    let _ = dialog.update(Message::Entry(EntryMessage::Method(EntryMethod::Password)));
    let _ = dialog.update(Message::Entry(EntryMessage::Password(SECRET.to_owned())));
    let (outcome, _) = dialog.update(Message::Connect);
    let Outcome::Connect {
        credential: Some(EnteredCredential::Password { username, .. }),
        ..
    } = outcome
    else {
        panic!("a password credential");
    };
    assert_eq!(username, "admin");
}

#[test]
fn a_connect_with_the_sessions_own_credential_carries_none() {
    let mut dialog = dialog();
    let _ = dialog.update(Message::Protocol(ProtocolChoice(ProfileProtocol::Sftp)));

    let (outcome, _) = dialog.update(Message::Connect);

    assert!(matches!(
        outcome,
        Outcome::Connect {
            protocol: ProfileProtocol::Sftp,
            credential: None
        }
    ));
}

#[test]
fn another_credential_connects_only_once_valid() {
    let mut dialog = dialog();
    own(&mut dialog, false);
    let _ = dialog.update(Message::Entry(EntryMessage::Method(EntryMethod::Password)));
    assert!(!dialog.is_valid(), "no password yet");
    let (outcome, _) = dialog.update(Message::Connect);
    assert!(matches!(outcome, Outcome::Open));

    enter_password(&mut dialog, SECRET);
    assert!(dialog.is_valid());
    let (outcome, _) = dialog.update(Message::Connect);

    let Outcome::Connect { credential, .. } = outcome else {
        panic!("connects");
    };
    assert_eq!(
        credential,
        Some(EnteredCredential::Password {
            username: "admin".into(),
            password: Zeroizing::new(SECRET.into()),
        })
    );
}

#[test]
fn a_saved_credential_is_listed_unfiltered_and_can_be_chosen() {
    let id = CredentialRef::random();
    let mut dialog = dialog();
    dialog.set_saved(SavedCredentials::Available(vec![CredentialName::new(
        id,
        Some("router".into()),
    )]));
    own(&mut dialog, false);
    let _ = dialog.update(Message::Protocol(ProtocolChoice(ProfileProtocol::Rdp)));
    let _ = dialog.update(Message::Entry(EntryMessage::Method(EntryMethod::Saved)));
    let _ = dialog.update(Message::Entry(EntryMessage::Saved(id)));

    let (outcome, _) = dialog.update(Message::Connect);

    assert!(matches!(
        outcome,
        Outcome::Connect {
            protocol: ProfileProtocol::Rdp,
            credential: Some(EnteredCredential::Saved(chosen)),
        } if chosen == id
    ));
}

#[test]
fn an_unopened_vault_is_named_in_place_of_the_saved_list() {
    let mut dialog = dialog();
    dialog.set_saved(SavedCredentials::Unopened);
    own(&mut dialog, false);
    let _ = dialog.update(Message::Entry(EntryMessage::Method(EntryMethod::Saved)));

    let shown = crate::widgets::test_support::texts::texts(dialog.view());

    let has = |value: &str| shown.iter().any(|text| text == value);
    assert!(has(strings::EDITOR_VAULT_UNOPENED), "{shown:?}");
    assert!(!has(strings::PROMPT_SAVED_NONE), "{shown:?}");
}

#[test]
fn a_typed_key_file_connects_and_cancel_connects_nothing() {
    let mut dialog = dialog();
    let _ = dialog.update(Message::Cancel);
    own(&mut dialog, false);
    let _ = dialog.update(Message::Entry(EntryMessage::Method(EntryMethod::KeyFile)));
    let _ = dialog.update(Message::Entry(EntryMessage::KeyPath("/keys/typed".into())));

    let (outcome, _) = dialog.update(Message::Connect);
    assert!(matches!(
        outcome,
        Outcome::Connect {
            credential: Some(EnteredCredential::KeyFile { .. }),
            ..
        }
    ));
    let (outcome, _) = dialog.update(Message::Cancel);
    assert!(matches!(outcome, Outcome::Cancelled));
}

#[test]
fn escape_cancels_and_enter_connects_only_while_valid() {
    let mut dialog = dialog();
    own(&mut dialog, false);
    let _ = dialog.update(Message::Entry(EntryMessage::Method(EntryMethod::Password)));

    let mut ui = Ui::new(dialog.view());
    let messages = ui.tap(Named::Escape);
    assert!(
        matches!(messages.as_slice(), [Message::Cancel]),
        "{messages:?}"
    );
    drop(ui);

    let mut ui = Ui::new(dialog.view());
    assert!(ui.tap(Named::Enter).is_empty(), "nothing to connect yet");
    drop(ui);

    enter_password(&mut dialog, SECRET);
    let mut ui = Ui::new(dialog.view());
    let messages = ui.tap(Named::Enter);
    assert!(
        matches!(messages.as_slice(), [Message::Connect]),
        "{messages:?}"
    );
}

#[test]
fn opening_focuses_the_protocol_list_and_the_credential_fields_join_the_tab_order() {
    let mut dialog = dialog();
    let mut ui = Ui::new(dialog.view());
    ui.focus(PROTOCOL_ID);
    assert_eq!(
        ui.focused(),
        Some(Ui::<Message>::named("one-time-connect-protocol"))
    );
    let own_only = ui.focusables().len();
    drop(ui);

    own(&mut dialog, false);
    let _ = dialog.update(Message::Entry(EntryMessage::Method(EntryMethod::Password)));
    let mut ui = Ui::new(dialog.view());

    assert!(
        ui.focusables().len() > own_only,
        "the username and password fields are tab stops"
    );
}

#[test]
fn nothing_typed_is_printed() {
    let mut dialog = dialog();
    enter_password(&mut dialog, SECRET);
    let (outcome, _) = dialog.update(Message::Connect);
    let Outcome::Connect { credential, .. } = outcome else {
        panic!("connects");
    };

    assert!(!format!("{credential:?}").contains(SECRET));
    assert!(
        !format!(
            "{:?}",
            Message::Entry(EntryMessage::Password(SECRET.into()))
        )
        .contains(SECRET)
    );
}
